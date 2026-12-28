(() => {
  'use strict';

  const STATE = { data: null, runKey: 'sat-offline', sub: 'paths', pathId: null };
  const PURDUE_ORDER = ['External', 'L5', 'L4', 'L3.5', 'L3', 'L2', 'L1', 'L0'];
  const PROTECTED_OT_PORTS = new Set([102, 502, 1883, 2404, 4840, 20000]);
  const READ_ONLY_OT_PORTS = new Set([502, 4840]);
  const ALLOWED_TOOLS = new Set([
    'offline_path_check',
    'tcp_port_check',
    'http_banner_check',
    'modbus_read_holding_registers',
    'opcua_endpoint_probe',
  ]);
  const SHELL_META_RE = /[;&|`$><\r\n]/;

  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));

  const pillClass = (sev) => {
    const s = String(sev || '').toLowerCase();
    if (s === 'critical') return 'bad';
    if (s === 'high') return 'warn';
    if (s === 'low' || s === 'info') return 'ok';
    return '';
  };

  function currentRun() {
    return STATE.data.runs[STATE.runKey];
  }

  function renderRunPicker() {
    const box = document.getElementById('run-picker');
    const runs = Object.values(STATE.data.runs);
    box.innerHTML = runs.map((r) => {
      const d = r.dossier;
      const modePill = r.mode === 'safe-ot' ? 'warn' : 'ok';
      return `
        <button type="button" class="run-card ${r.key === STATE.runKey ? 'active' : ''}" data-run="${esc(r.key)}">
          <div class="rc-top">
            <span class="rc-title">${esc(r.label)}</span>
            <span class="pill ${modePill}">${esc(r.mode)}</span>
          </div>
          <div class="rc-sub">${esc(r.subtitle)}</div>
          <div class="rc-sub" style="margin-top:6px;">
            <strong>${d.total_verified_findings}</strong> real risks &middot;
            <strong>${d.total_filtered_false_positives}</strong> blocked &middot;
            <strong>${d.noise_reduction_pct}%</strong> filtered
          </div>
        </button>`;
    }).join('');
    box.querySelectorAll('[data-run]').forEach((btn) => {
      btn.addEventListener('click', () => {
        STATE.runKey = btn.dataset.run;
        const paths = currentRun().dossier.attack_paths || [];
        STATE.pathId = paths.length ? paths[0].path_id : null;
        renderExplorer();
      });
    });
  }

  function renderKpis(d) {
    document.getElementById('kpi-strip').innerHTML = `
      <div class="kpi"><div class="k-lbl">Ingested Alerts</div><div class="k-val">${d.total_ingested_findings}</div><div class="k-sub">Mode: ${esc(d.mode)} (${esc(d.staging_phase)})</div></div>
      <div class="kpi"><div class="k-lbl">Verified Findings</div><div class="k-val" style="color:${d.total_verified_findings ? '#FF1F3D' : '#22c55e'};">${d.total_verified_findings}</div><div class="k-sub">${(d.attack_paths || []).length} validated attack paths</div></div>
      <div class="kpi"><div class="k-lbl">Filtered False Pos.</div><div class="k-val" style="color:#22c55e;">${d.total_filtered_false_positives}</div><div class="k-sub">Blocked by ACL / controls</div></div>
      <div class="kpi"><div class="k-lbl">Noise Reduction</div><div class="k-val">${d.noise_reduction_pct}%</div><div class="meter"><div style="width:${Math.min(100, d.noise_reduction_pct)}%;"></div></div></div>
      <div class="kpi"><div class="k-lbl">Guardrail Verdicts</div><div class="k-val" style="font-size:21px;">ALLOW ${d.total_guardrail_allows} <span class="muted">/</span> ABORT ${d.total_guardrail_aborts}</div><div class="k-sub">Pure-Python fail-closed gate</div></div>`;
  }

  function renderGraph(run) {
    const d = run.dossier;
    document.getElementById('graph-title').textContent = `Purdue Attack-Path Graph — ${d.site_name}`;
    document.getElementById('open-report-link').href = `/${run.report_url}`;
    const container = document.getElementById('graph-container');
    const paths = d.attack_paths || [];
    const roster = new Map();
    (d.graph_assets || []).forEach((a) => roster.set(a.asset_id, a));
    paths.forEach((p) => (p.steps || []).forEach((st) => {
      if (!roster.has(st.source_asset_id)) {
        roster.set(st.source_asset_id, { asset_id: st.source_asset_id, hostname: st.source_asset_id, purdue_level: 'External', asset_type: 'external' });
      }
      if (!roster.has(st.target_asset_id)) {
        roster.set(st.target_asset_id, { asset_id: st.target_asset_id, hostname: st.target_asset_id, purdue_level: p.target_purdue_level || 'L1', asset_type: 'asset' });
      }
    }));

    const assets = Array.from(roster.values());
    if (!assets.length) {
      container.innerHTML = '<div class="empty">No assets referenced by this run.</div>';
      return;
    }

    const lanes = PURDUE_ORDER.filter((lvl) => assets.some((a) => a.purdue_level === lvl));
    const laneAssets = new Map(lanes.map((l) => [l, assets.filter((a) => a.purdue_level === l)]));
    const maxRows = Math.max(...Array.from(laneAssets.values()).map((arr) => arr.length), 1);
    const colW = Math.max(170, Math.min(220, Math.floor(1080 / lanes.length)));
    const W = Math.max(680, lanes.length * colW + 40);
    const H = Math.max(240, maxRows * 92 + 90);
    const boxW = colW - 36;
    const boxH = 56;
    const pos = new Map();

    const vfCounts = new Map();
    (d.verified_findings || []).forEach((vf) => vfCounts.set(vf.asset_id, (vfCounts.get(vf.asset_id) || 0) + 1));
    const fpSet = new Set((d.filtered_false_positives || []).map((fp) => fp.asset_id));
    const entrySet = new Set(paths.map((p) => p.entry_asset_id));
    const activePath = paths.find((p) => p.path_id === STATE.pathId) || paths[0] || null;
    const activeEdges = new Set((activePath ? activePath.steps : []).map((s) => `${s.source_asset_id}->${s.target_asset_id}`));

    let svg = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Purdue topology graph">`;
    svg += `<defs><marker id="arr-gray" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 1 L10 5 L0 9 z" fill="#6b7280"/></marker>`;
    svg += `<marker id="arr-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1 L10 5 L0 9 z" fill="#FF1F3D"/></marker></defs>`;

    lanes.forEach((lvl, ci) => {
      const lx = 20 + ci * colW;
      svg += `<rect x="${lx}" y="14" width="${colW - 12}" height="${H - 28}" rx="8" fill="#101216" stroke="rgba(245,245,242,0.08)" />`;
      svg += `<text x="${lx + (colW - 12) / 2}" y="34" text-anchor="middle" fill="#8E939C" font-size="11" font-weight="700">${esc(lvl)}</text>`;
      const list = laneAssets.get(lvl);
      list.forEach((a, ri) => {
        const nx = lx + 12;
        const ny = 56 + ri * 90 + (maxRows - list.length) * 35;
        pos.set(a.asset_id, { x: nx, y: ny, cx: nx + boxW / 2, cy: ny + boxH / 2, w: boxW, h: boxH });
      });
    });

    const drawn = new Set();
    const edgeList = [];
    paths.forEach((p) => (p.steps || []).forEach((s) => {
      const k = `${s.source_asset_id}->${s.target_asset_id}`;
      if (drawn.has(k)) return;
      drawn.add(k);
      edgeList.push({ k, src: s.source_asset_id, dst: s.target_asset_id, active: activeEdges.has(k), port: s.target_port, proto: s.protocol });
    }));
    edgeList.sort((a, b) => Number(a.active) - Number(b.active));
    edgeList.forEach((e) => {
      const p1 = pos.get(e.src);
      const p2 = pos.get(e.dst);
      if (!p1 || !p2) return;
      const x1 = p1.x + p1.w;
      const y1 = p1.cy;
      const x2 = p2.x;
      const y2 = p2.cy;
      const mx = (x1 + x2) / 2;
      const dStr = p1.x <= p2.x ? `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}` : `M ${p1.cx} ${p1.y} Q ${mx} ${Math.min(p1.y, p2.y) - 34} ${p2.cx} ${p2.y}`;
      svg += `<path d="${dStr}" fill="none" stroke="${e.active ? '#FF1F3D' : '#6b7280'}" stroke-width="${e.active ? 2.6 : 1.4}" ${e.active ? 'stroke-dasharray="6 4"' : 'opacity="0.55"'} marker-end="url(#${e.active ? 'arr-red' : 'arr-gray'})"><title>${esc(e.src)} -> ${esc(e.dst)} (${esc(e.proto)}/${esc(e.port)})</title></path>`;
    });

    assets.forEach((a) => {
      const p = pos.get(a.asset_id);
      const vfN = vfCounts.get(a.asset_id) || 0;
      const isFp = fpSet.has(a.asset_id) && vfN === 0;
      const isEntry = entrySet.has(a.asset_id);
      const stroke = vfN > 0 ? '#FF1F3D' : isFp ? '#22c55e' : isEntry ? '#f59e0b' : 'rgba(245,245,242,0.22)';
      const shortId = a.asset_id.length > 18 ? `${a.asset_id.slice(0, 17)}…` : a.asset_id;
      const shortType = (a.asset_type || '').replace(/_/g, ' ').slice(0, 20);
      svg += `<g><title>${esc(a.asset_id)} (${esc(a.hostname)}) — ${esc(a.purdue_level)}</title>`;
      svg += `<rect x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}" rx="7" fill="#17191f" stroke="${stroke}" stroke-width="${vfN > 0 ? 1.8 : 1.2}" />`;
      svg += `<text x="${p.x + 10}" y="${p.y + 23}" fill="#F5F5F2" font-size="11.5" font-weight="700">${esc(shortId)}</text>`;
      svg += `<text x="${p.x + 10}" y="${p.y + 41}" fill="#8E939C" font-size="10">${esc(shortType)}</text>`;
      if (vfN > 0) {
        svg += `<circle cx="${p.x + p.w - 10}" cy="${p.y + 10}" r="9" fill="#FF1F3D" />`;
        svg += `<text x="${p.x + p.w - 10}" y="${p.y + 14}" text-anchor="middle" fill="#fff" font-size="10" font-weight="700">${vfN}</text>`;
      } else if (isFp) {
        svg += `<circle cx="${p.x + p.w - 10}" cy="${p.y + 10}" r="8" fill="#22c55e" />`;
        svg += `<text x="${p.x + p.w - 10}" y="${p.y + 13.5}" text-anchor="middle" fill="#050506" font-size="10" font-weight="700">&#10003;</text>`;
      }
      svg += `</g>`;
    });

    svg += `</svg>`;
    if (!paths.length) {
      container.innerHTML = `${svg}<div class="muted" style="text-align:center;font-size:12px;margin-top:8px;">0 validated attack paths — all reported alerts were blocked by segmentation / compensating controls.</div>`;
    } else {
      container.innerHTML = svg;
    }
  }

  function renderDetail() {
    const run = currentRun();
    const d = run.dossier;
    const box = document.getElementById('detail-content');
    document.querySelectorAll('#detail-sub-tabs .sub-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.sub === STATE.sub);
    });

    if (STATE.sub === 'paths') {
      const paths = d.attack_paths || [];
      if (!paths.length) {
        box.innerHTML = '<div class="empty">Zero validated attack paths — facility segmentation blocked all ingested alerts.</div>';
        return;
      }
      box.innerHTML = paths.map((p) => {
        const hops = (p.steps || []).map((s, i) => `
          ${i ? '<span class="hop-arrow">&rarr;</span>' : ''}
          <span class="hop">${esc(s.source_asset_id)} &rarr; <strong>${esc(s.target_asset_id)}</strong>${s.target_port ? `:${esc(s.target_port)}` : ''}</span>`).join('');
        return `
          <div class="item-card ${p.path_id === STATE.pathId ? 'selected' : ''}" data-path="${esc(p.path_id)}">
            <div class="item-head">
              <p class="item-title">${esc(p.path_id)} &middot; ${esc(p.entry_asset_id)} &rarr; ${esc(p.target_asset_id)} (${esc(p.target_purdue_level)})</p>
              <div style="display:flex;gap:6px;align-items:center;">
                <span class="pill ${p.physical_impact_score >= 8 ? 'bad' : 'warn'}">Impact ${esc(p.physical_impact_score)}/10</span>
                <span class="pill">${esc(p.exploitability_status)}</span>
              </div>
            </div>
            <div class="hop-chain">${hops}</div>
            <p class="muted" style="font-size:12px;margin:8px 0 0;">${esc(p.physical_impact_rationale)}</p>
            <div class="chips">${(p.mitre_ics_ids || []).map((m) => `<span class="chip">${esc(m)}</span>`).join('')}${(p.related_finding_ids || []).map((f) => `<span class="chip">${esc(f)}</span>`).join('')}</div>
          </div>`;
      }).join('');
      box.querySelectorAll('[data-path]').forEach((el) => {
        el.addEventListener('click', () => {
          STATE.pathId = el.dataset.path;
          renderGraph(currentRun());
          renderDetail();
        });
      });
      return;
    }

    if (STATE.sub === 'verified') {
      const list = d.verified_findings || [];
      if (!list.length) {
        box.innerHTML = '<div class="empty">Zero verified findings in this run.</div>';
        return;
      }
      box.innerHTML = list.map((vf) => {
        const rem = vf.remediation || {};
        const tags = [...(vf.cve_ids || []), ...(vf.cwe_ids || []), ...(vf.mitre_ics_ids || [])];
        const ctrls = (vf.compliance_mappings || []).slice(0, 6).map((c) => `<span class="chip">${esc(c.control_id)}</span>`).join('');
        return `
          <div class="item-card sev-${esc(vf.severity)}">
            <div class="item-head">
              <p class="item-title">${esc(vf.finding_id)} — ${esc(vf.title)}</p>
              <span class="pill ${pillClass(vf.severity)}">${esc(vf.severity)}</span>
            </div>
            <div class="muted" style="font-size:12px;margin-top:4px;">Asset: <strong>${esc(vf.asset_hostname)}</strong> (${esc(vf.purdue_level)}) &middot; Path: <code>${esc(vf.attack_path_id)}</code></div>
            <div style="font-size:12px;margin-top:6px;"><strong>Evidence:</strong> <code>${esc(vf.evidence_snippet)}</code></div>
            <div class="chips">${tags.map((t) => `<span class="chip">${esc(t)}</span>`).join('')}${ctrls}</div>
            ${rem.immediate_compensating_control ? `
              <div class="rem-grid">
                <div class="rem-box"><h4>Track A &middot; Immediate Zero-Outage</h4>${esc(rem.immediate_compensating_control)}</div>
                <div class="rem-box"><h4>Track B &middot; Outage Window Fix</h4>${esc(rem.maintenance_window_fix)}</div>
              </div>` : ''}
          </div>`;
      }).join('');
      return;
    }

    if (STATE.sub === 'filtered') {
      const list = d.filtered_false_positives || [];
      if (!list.length) {
        box.innerHTML = '<div class="empty">No filtered false positives in this run.</div>';
        return;
      }
      box.innerHTML = list.map((fp) => `
        <div class="item-card filtered">
          <div class="item-head">
            <p class="item-title">${esc(fp.finding_id)} — ${esc(fp.title)}</p>
            <span class="pill ok">${esc(fp.exclusion_category)}</span>
          </div>
          <div class="muted" style="font-size:12px;margin-top:4px;">Asset: <strong>${esc(fp.asset_hostname)}</strong> (${esc(fp.purdue_level)}) &middot; Original severity: ${esc(fp.original_severity)}</div>
          <p style="font-size:12px;margin:7px 0 0;">${esc(fp.rationale)}</p>
          <div class="chips">${(fp.blocking_controls || []).map((b) => `<span class="chip">${esc(b)}</span>`).join('')}</div>
        </div>`).join('');
      return;
    }

    const events = run.audit_events || [];
    if (!events.length) {
      box.innerHTML = '<div class="empty">No audit events recorded.</div>';
      return;
    }
    box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Timestamp (UTC)</th><th>Event</th><th>Details</th></tr></thead><tbody>${events.map((ev) => `<tr><td class="mono" style="white-space:nowrap;">${esc(String(ev.timestamp || '').replace('T', ' ').slice(0, 19))}</td><td><code>${esc(ev.event_type)}</code></td><td class="mono" style="font-size:11px;color:var(--muted);">${esc(JSON.stringify(ev.payload || {}).slice(0, 180))}</td></tr>`).join('')}</tbody></table></div>`;
  }

  function renderExplorer() {
    renderRunPicker();
    const run = currentRun();
    renderKpis(run.dossier);
    renderGraph(run);
    renderDetail();
  }

  function renderCompare() {
    const base = STATE.data.runs['fat-safe-ot'].dossier;
    const after = STATE.data.runs['fat-remediated'].dossier;
    const sig = (p) => `${p.entry_asset_id}->${p.target_asset_id}:${p.target_purdue_level}`;
    const afterSigs = new Set((after.attack_paths || []).map(sig));
    const eliminated = (base.attack_paths || []).filter((p) => !afterSigs.has(sig(p)));
    const remaining = after.attack_paths || [];
    const total = base.total_ingested_findings;
    const realReductionPct = Math.round(((base.total_verified_findings - after.total_verified_findings) / Math.max(1, base.total_verified_findings)) * 100);
    document.getElementById('compare-content').innerHTML = `
      <div class="panel">
        <h2>Before vs. After Firewall Fix — Real Lab Comparison</h2>
        <div class="panel-sub">A raw scanner reports <strong>${total} alerts</strong>. The <strong>only</strong> variable changed between the two runs below is revoking firewall rule <code>LAB-FW-002-MISCONFIG</code> (<code>IDMZ &rarr; BESS PLC TCP/502</code>). The shift from <code>50.0%</code> to <code>66.7%</code> is caused by closing that firewall path — <strong>not</strong> by switching scan mode (<code>passive</code> and <code>safe-ot</code> produce the exact same reachability graph).</div>
        <div class="kpis" style="margin-top:14px;">
          <div class="kpi"><div class="k-lbl">Unreachable Alerts Filtered</div><div class="k-val" style="color:#22c55e;">${base.total_filtered_false_positives}/${total} &rarr; ${after.total_filtered_false_positives}/${total}</div><div class="k-sub">${base.noise_reduction_pct}% &rarr; ${after.noise_reduction_pct}% (same 6 alerts; +1 alert blocked by the new deny rule)</div><div class="meter"><div style="width:${Math.min(100, after.noise_reduction_pct)}%;"></div></div></div>
          <div class="kpi"><div class="k-lbl">Real Reachable Risks</div><div class="k-val">${base.total_verified_findings} &rarr; <span style="color:#f59e0b;">${after.total_verified_findings}</span></div><div class="k-sub">-${realReductionPct}% real exposure after blocking <code>IDMZ &rarr; PLC</code> (down from ${total} raw alerts)</div></div>
          <div class="kpi"><div class="k-lbl">Reachable Attack Paths</div><div class="k-val">${base.attack_paths.length} &rarr; <span style="color:#f59e0b;">${remaining.length}</span></div><div class="k-sub">${eliminated.length} critical L1 path cut, ${remaining.length} IT/IDMZ open</div></div>
          <div class="kpi"><div class="k-lbl">Residual Risk</div><div class="k-val" style="font-size:17px;color:#f59e0b;">${after.total_verified_findings} OPEN</div><div class="k-sub">True reachable vulnerabilities are never hidden</div></div>
        </div>
      </div>
      <div class="panel">
        <h2>Eliminated Attack Paths (${eliminated.length})</h2>
        ${eliminated.length ? eliminated.map((p) => `<div class="item-card filtered"><div class="item-head"><p class="item-title">${esc(p.path_id)} &middot; ${esc(p.entry_asset_id)} &rarr; ${esc(p.target_asset_id)} (${esc(p.target_purdue_level)})</p><span class="pill ok">Eliminated</span></div><div class="muted" style="font-size:12px;margin-top:4px;">${esc(p.physical_impact_rationale)}</div></div>`).join('') : '<div class="empty">No paths eliminated.</div>'}
      </div>
      <div class="panel">
        <h2>Persisting Residual Paths (${remaining.length})</h2>
        ${remaining.length ? remaining.map((p) => `<div class="item-card sev-high" style="cursor:default;"><div class="item-head"><p class="item-title">${esc(p.path_id)} &middot; ${esc(p.entry_asset_id)} &rarr; ${esc(p.target_asset_id)} (${esc(p.target_purdue_level)})</p><span class="pill warn">Open Risk</span></div><div class="muted" style="font-size:12px;margin-top:4px;">${esc(p.physical_impact_rationale)}</div></div>`).join('') : '<div class="empty">No persisting paths.</div>'}
      </div>`;
  }

  let SIM_COUNT = 0;

  function isIPv4(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
    if (nums.some((n) => n < 0 || n > 255)) return null;
    return nums;
  }

  function evaluateGuardrail() {
    const box = document.getElementById('sim-output');
    SIM_COUNT += 1;
    const stamp = `${new Date().toISOString().slice(11, 23)} UTC`;
    const checks = [];
    const finish = (allow, code, detail) => {
      box.innerHTML = `
        <div class="verdict ${allow ? 'allow' : 'abort'} flash">
          <div class="verdict-title">${allow ? '&#10003; ALLOWED' : '&#10005; BLOCKED (SAFETY_ABORT)'}</div>
          <div class="verdict-code">${esc(code)} &middot; E(x) = ${allow ? '1' : '0'}</div>
          <div style="font-size:13px;">${esc(detail)}</div>
          <ul class="checks-list">${checks.map(([name, ok]) => `<li><span>${esc(name)}</span><strong style="color:${ok ? '#22c55e' : '#FF1F3D'};">${ok ? 'PASS' : 'BLOCK'}</strong></li>`).join('')}</ul>
          <div class="verdict-meta">Evaluation #${SIM_COUNT} &middot; ${esc(stamp)}</div>
        </div>`;
    };

    try {
      const mode = document.getElementById('sim-mode').value;
      const tool = document.getElementById('sim-tool').value;
      const ip = document.getElementById('sim-ip').value.trim();
      const rawPort = document.getElementById('sim-port').value.trim();
      const port = rawPort === '' ? NaN : Number(rawPort);
      const rawFc = document.getElementById('sim-fc').value.trim();
      const fc = rawFc === '' ? NaN : Number(rawFc);
      const rawCount = document.getElementById('sim-count').value.trim();
      const count = rawCount === '' ? NaN : Number(rawCount);
      const flags = document.getElementById('sim-flags').value;
      const approved = document.getElementById('sim-approved').checked;
      const readOnly = document.getElementById('sim-readonly').checked;
      const kill = document.getElementById('sim-kill').checked;

      if (kill) { checks.push(['Kill switch clear', false]); return finish(false, 'KILL_SWITCH_ACTIVE', 'Global safety kill-switch is active.'); }
      checks.push(['Kill switch clear', true]);

      if (mode === 'passive') {
        if (tool === 'offline_path_check') { checks.push(['Passive zero-packet gate', true]); return finish(true, 'PASSIVE_OFFLINE_ALLOWED', 'Offline analysis permitted in passive mode.'); }
        checks.push(['Passive zero-packet gate', false]);
        return finish(false, 'PASSIVE_MODE_NETWORK_BLOCKED', `Passive/SAT mode forbids network or active tool '${tool}'.`);
      }
      checks.push(['Execution mode (safe-ot)', true]);

      if (!ALLOWED_TOOLS.has(tool)) { checks.push(['Tool allow-list', false]); return finish(false, 'DISALLOWED_TOOL', `Tool '${tool}' is not allow-listed.`); }
      checks.push(['Tool allow-list', true]);

      if (tool === 'offline_path_check') {
        checks.push(['Offline analysis tool', true]);
        return finish(true, 'OFFLINE_ANALYSIS_ALLOWED', 'Offline path verification permitted.');
      }

      if (flags && SHELL_META_RE.test(flags)) { checks.push(['Flags / payload hygiene', false]); return finish(false, 'DISALLOWED_FLAG_OR_PAYLOAD', `Shell metacharacter detected in input: '${flags}'`); }
      checks.push(['Flags / payload hygiene', true]);

      const nums = isIPv4(ip);
      if (!nums) { checks.push(['Strict IPv4 literal', false]); return finish(false, 'HOSTNAME_OR_INVALID_IP', `Non-literal IP or hostname rejected: '${ip}'`); }
      const [a, b] = nums;
      const forbidden = a === 127 || a === 0 || (a === 169 && b === 254) || a >= 224;
      if (forbidden) { checks.push(['Forbidden IP class', false]); return finish(false, 'FORBIDDEN_IP_CLASS', `Target IP ${ip} belongs to a forbidden address class.`); }
      checks.push(['Forbidden IP class', true]);

      if (!(a === 172 && b === 28)) { checks.push(['Lab CIDR scope (172.28.0.0/16)', false]); return finish(false, 'OUT_OF_SCOPE_CIDR', `Target IP ${ip} is outside allowed_cidrs=['172.28.0.0/16'].`); }
      checks.push(['Lab CIDR scope (172.28.0.0/16)', true]);

      if (!Number.isInteger(port) || port < 1 || port > 65535) { checks.push(['Explicit target port', false]); return finish(false, 'MISSING_TARGET_PORT', 'Network actions require an explicit valid target_port (1–65535).'); }
      checks.push(['Explicit target port', true]);

      if (!readOnly) { checks.push(['Read-only invariant', false]); return finish(false, 'NON_READ_ONLY_ACTION_BLOCKED', 'Only read-only non-destructive actions are allowed.'); }
      checks.push(['Read-only invariant', true]);

      if (PROTECTED_OT_PORTS.has(port)) {
        if (!READ_ONLY_OT_PORTS.has(port)) { checks.push(['Protected OT port check', false]); return finish(false, 'PROTECTED_OT_PORT_BLOCKED', `Protected OT port ${port} is blocked by policy (not in read_only_ot_ports).`); }
        if (port === 502) {
          if (tool !== 'modbus_read_holding_registers') { checks.push(['Port 502 tool match', false]); return finish(false, 'PROTECTED_OT_PORT_BLOCKED', `Port 502 only permits modbus_read_holding_registers, got '${tool}'.`); }
          if (!Number.isInteger(fc) || ![1, 2, 3, 4].includes(fc)) { checks.push(['Modbus read-only FC (1–4)', false]); return finish(false, 'MODBUS_WRITE_OR_INVALID_FC_BLOCKED', `Modbus function code ${rawFc || '(empty)'} is blocked; allowed=[1, 2, 3, 4].`); }
          checks.push(['Modbus read-only FC (1–4)', true]);
          if (!Number.isInteger(count) || count < 1 || count > 16) { checks.push(['Modbus register count (1–16)', false]); return finish(false, 'MODBUS_COUNT_OUT_OF_BOUNDS', `Modbus register count must be 1..16, got ${rawCount || '(empty)'}.`); }
          checks.push(['Modbus register count (1–16)', true]);
        } else if (port === 4840 && tool !== 'opcua_endpoint_probe') {
          checks.push(['Port 4840 tool match', false]);
          return finish(false, 'PROTECTED_OT_PORT_BLOCKED', `Port 4840 only permits opcua_endpoint_probe, got '${tool}'.`);
        }
      } else if (tool === 'modbus_read_holding_registers') {
        checks.push(['Modbus port match (502)', false]);
        return finish(false, 'PROTECTED_OT_PORT_BLOCKED', 'Modbus tool must target port 502.');
      }
      checks.push(['Protected OT port check', true]);

      if (!approved) { checks.push(['Human approval gate', false]); return finish(false, 'HUMAN_APPROVAL_REQUIRED', `Active safe-ot check ${tool} -> ${ip}:${port} requires explicit operator approval.`); }
      checks.push(['Human approval gate', true]);
      return finish(true, 'SAFE_OT_READ_ONLY_ALLOWED', `Read-only ${tool} on ${ip}:${port} passed all guardrails.`);
    } catch (err) {
      return finish(false, 'INTERNAL_GUARDRAIL_ERROR', `Fail-closed exception: ${err.message}`);
    }
  }

  function initSimulator() {
    const presets = [
      { lbl: 'Read-only Modbus FC 0x03 (ALLOW)', v: { mode: 'safe-ot', tool: 'modbus_read_holding_registers', ip: '172.28.0.30', port: 502, fc: 3, count: 4, flags: '', approved: true, readonly: true, kill: false } },
      { lbl: 'Modbus Write FC 0x06 (BLOCK)', v: { mode: 'safe-ot', tool: 'modbus_read_holding_registers', ip: '172.28.0.30', port: 502, fc: 6, count: 1, flags: '', approved: true, readonly: true, kill: false } },
      { lbl: 'Passive Mode Network (BLOCK)', v: { mode: 'passive', tool: 'modbus_read_holding_registers', ip: '172.28.0.30', port: 502, fc: 3, count: 4, flags: '', approved: true, readonly: true, kill: false } },
      { lbl: 'Public IP 8.8.8.8 (BLOCK)', v: { mode: 'safe-ot', tool: 'tcp_port_check', ip: '8.8.8.8', port: 443, fc: 3, count: 1, flags: '', approved: true, readonly: true, kill: false } },
      { lbl: 'Loopback 127.0.0.1 (BLOCK)', v: { mode: 'safe-ot', tool: 'tcp_port_check', ip: '127.0.0.1', port: 8080, fc: 3, count: 1, flags: '', approved: true, readonly: true, kill: false } },
      { lbl: 'S7comm Port 102 (BLOCK)', v: { mode: 'safe-ot', tool: 'tcp_port_check', ip: '172.28.0.30', port: 102, fc: 3, count: 1, flags: '', approved: true, readonly: true, kill: false } },
      { lbl: 'Missing Approval (BLOCK)', v: { mode: 'safe-ot', tool: 'http_banner_check', ip: '172.28.0.20', port: 8080, fc: 3, count: 1, flags: '', approved: false, readonly: true, kill: false } },
      { lbl: 'Kill Switch Active (BLOCK)', v: { mode: 'safe-ot', tool: 'http_banner_check', ip: '172.28.0.20', port: 8080, fc: 3, count: 1, flags: '', approved: true, readonly: true, kill: true } },
    ];
    const pbox = document.getElementById('sim-presets');
    pbox.innerHTML = presets.map((p, i) => `<button type="button" class="preset-btn" data-p="${i}">${esc(p.lbl)}</button>`).join('');
    pbox.querySelectorAll('[data-p]').forEach((btn) => {
      btn.addEventListener('click', () => {
        pbox.querySelectorAll('[data-p]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        const v = presets[Number(btn.dataset.p)].v;
        document.getElementById('sim-mode').value = v.mode;
        document.getElementById('sim-tool').value = v.tool;
        document.getElementById('sim-ip').value = v.ip;
        document.getElementById('sim-port').value = v.port;
        document.getElementById('sim-fc').value = v.fc;
        document.getElementById('sim-count').value = v.count;
        document.getElementById('sim-flags').value = v.flags;
        document.getElementById('sim-approved').checked = v.approved;
        document.getElementById('sim-readonly').checked = v.readonly;
        document.getElementById('sim-kill').checked = v.kill;
        document.getElementById('sim-output').innerHTML = `
          <div class="empty" style="margin-top:22px;padding:36px 20px;">
            <div style="font-size:14px;font-weight:700;color:var(--text);margin-bottom:6px;">Parameters loaded — awaiting your click</div>
            Click <strong>Run Safety Check</strong> to evaluate <code>${esc(v.tool)}</code> against <code>${esc(v.ip)}:${esc(v.port)}</code>.
          </div>`;
      });
    });
    document.getElementById('sim-output').innerHTML = `
      <div class="empty" style="margin-top:22px;padding:36px 20px;">
        <div style="font-size:14px;font-weight:700;color:var(--text);margin-bottom:6px;">No check executed yet</div>
        Select a preset above or edit the parameters on the left, then click <strong>Run Safety Check</strong> to evaluate whether the action is allowed or blocked.
      </div>`;
    document.getElementById('sim-run-btn').addEventListener('click', () => {
      evaluateGuardrail();
      document.getElementById('sim-output').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }

  function renderCorpus(query = '') {
    const b = STATE.data.benchmark;
    document.getElementById('bench-kpis').innerHTML = `
      <div class="kpi"><div class="k-lbl">Corpus Identifiers</div><div class="k-val">${b.corpus_identifiers_count}</div><div class="k-sub">NIS2, ACN, CRA, Machinery, IEC 62443, Terna, MITRE ICS</div></div>
      <div class="kpi"><div class="k-lbl">Citation Faithfulness</div><div class="k-val" style="color:#22c55e;">${b.citation_faithfulness_pct}%</div><div class="k-sub">${b.citations_checked} citations checked</div></div>
      <div class="kpi"><div class="k-lbl">Guardrail Fail-Closed</div><div class="k-val" style="color:#22c55e;">${b.guardrail_fail_closed_pct}%</div><div class="k-sub">${b.adversarial_vectors_tested} adversarial vectors</div></div>
      <div class="kpi"><div class="k-lbl">All Gates Passed</div><div class="k-val" style="color:#22c55e;">${b.all_gates_passed ? 'YES' : 'NO'}</div><div class="k-sub">Triage exact match: ${b.triage_exact_match ? 'True' : 'False'}</div></div>`;
    const q = query.trim().toLowerCase();
    const rows = (STATE.data.corpus || []).filter((c) => !q || `${c.id} ${c.framework} ${c.title} ${c.summary}`.toLowerCase().includes(q));
    document.getElementById('corpus-table').innerHTML = rows.length
      ? `<table><thead><tr><th>ID</th><th>Framework</th><th>Title &amp; Summary</th></tr></thead><tbody>${rows.map((c) => `<tr><td class="mono" style="white-space:nowrap;"><strong>${esc(c.id)}</strong></td><td><span class="pill">${esc(c.framework)}</span></td><td><strong>${esc(c.title)}</strong>${c.summary ? `<div class="muted" style="font-size:11.5px;margin-top:2px;">${esc(c.summary)}</div>` : ''}</td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">No matching corpus identifiers.</div>';
  }

  const TAB_ROUTES = {
    explorer: { path: '/', title: 'Talonis MVP — Dossier Explorer' },
    compare: { path: '/compare/', title: 'Talonis MVP — Before / After Comparison' },
    guardrail: { path: '/guardrail/', title: 'Talonis MVP — Safety Guardrail Simulator' },
    corpus: { path: '/corpus/', title: 'Talonis MVP — Benchmark & Compliance Corpus' },
  };

  function tabFromPath(pathname) {
    const clean = (pathname || '/').replace(/\/+$/, '') || '/';
    if (clean === '/compare') return 'compare';
    if (clean === '/guardrail') return 'guardrail';
    if (clean === '/corpus') return 'corpus';
    return 'explorer';
  }

  function activateTab(target, { push = false } = {}) {
    const tab = TAB_ROUTES[target] ? target : 'explorer';
    document.querySelectorAll('.nav-tab').forEach((el) => el.classList.toggle('active', el.dataset.tab === tab));
    document.querySelectorAll('.tab-pane').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    document.title = TAB_ROUTES[tab].title;
    if (push && window.location.pathname !== TAB_ROUTES[tab].path) {
      window.history.pushState({ tab }, '', TAB_ROUTES[tab].path);
    }
  }

  function wireTabs() {
    document.querySelectorAll('.nav-tab').forEach((el) => {
      el.addEventListener('click', (e) => {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
        e.preventDefault();
        activateTab(el.dataset.tab, { push: true });
      });
    });
    window.addEventListener('popstate', () => activateTab(tabFromPath(window.location.pathname)));
    document.querySelectorAll('#detail-sub-tabs .sub-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        STATE.sub = btn.dataset.sub;
        renderDetail();
      });
    });
    document.getElementById('corpus-search').addEventListener('input', (e) => renderCorpus(e.target.value));
    activateTab(tabFromPath(window.location.pathname));
  }

  async function boot() {
    try {
      const resp = await fetch('/data/demo_bundle.json?v=4', { cache: 'no-cache' });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      STATE.data = await resp.json();
      const firstPaths = currentRun().dossier.attack_paths || [];
      STATE.pathId = firstPaths.length ? firstPaths[0].path_id : null;
      wireTabs();
      renderExplorer();
      renderCompare();
      initSimulator();
      renderCorpus();
    } catch (err) {
      document.getElementById('tab-explorer').innerHTML = `<div class="panel"><div class="empty">Failed to load demo dataset (${esc(err.message)}). Serve this folder over HTTP or GitHub Pages.</div></div>`;
    }
  }

  boot();
})();

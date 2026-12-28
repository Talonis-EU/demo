# Talonis MVP — Interactive Browser Demo

Static, zero-install interactive preview served via GitHub Pages at [demo.talonis.org](https://demo.talonis.org).

All dossiers, attack paths, compliance reports, and benchmark metrics in `data/demo_bundle.json` and `reports/` are real pre-computed outputs generated from the Talonis MVP (`v0.1-course-mvp`) using synthetic BESS lab data. No network packets leave the visitor's browser.

## What You Can Explore
- **Dossier Explorer:** Switch across 4 real runs (passive SAT, isolated FAT safe-ot baseline, Day-1 conduit cut partial remediation, multi-tool raw exports), click attack paths on the Purdue SVG graph, inspect Track A/B remediation & filtered false positives, view the audit log, and open the full standalone HTML dossiers.
- **Before / After:** Side-by-side comparison on the same 6 alerts before and after revoking the misconfigured `IDMZ -> BESS PLC` rule (`3 -> 2` verified findings, `3 -> 2` paths, `50.0% -> 66.7%` noise reduction, with honest residual risk retained).
- **Guardrail Simulator:** Client-side port of `safety_guardrail.py` (`E(x) ∈ {0, 1}`) with 8 quick presets testing passive isolation, CIDR scope, read-only Modbus, protected OT ports, approval gate, and kill-switch.
- **Benchmark & Corpus:** Automated scorecard (`100%` citation faithfulness, `100%` fail-closed guardrails) and searchable 71-ID local compliance/threat corpus.

## Deployment
Served directly from the repository root on `main` via GitHub Pages with custom domain `demo.talonis.org` (`CNAME`).

## License
Released under the [MIT License](LICENSE).

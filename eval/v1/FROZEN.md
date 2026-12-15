# Freeze record

Version: v1
Frozen: 2026-11-24
Cases: 50 (40 dev / 10 holdout)
SHA-256: d63cc781153d75b4689bd8b1f687c23e9dbde419c2d8f4962105d3ae0a0f1a8e
Files hashed: pii_proxy/dataset.py, pii_proxy/eval.py, EVAL.md
Pass threshold: dev rules-only recall >= 0.80, precision >= 0.95; holdout rules-only recall >= 0.80, precision >= 0.90; rules-plus-model recall/precision >= 0.90; residual leaks 9 (bare person names); round-trip 100 of 100

## How the hash was computed

sha256sum over the concatenation of the three files in this order:
pii_proxy/dataset.py, pii_proxy/eval.py, EVAL.md.

Per-file hashes at freeze time (2026-12-04 re-run of the v1 artefacts):
- pii_proxy/dataset.py: 388156bb8c996a66b9ec66123cb8ef1f1a671402f5f90e29b506accde4eda6e5
- pii_proxy/eval.py: 08e7612d7ab3b9ecac5571ffd4bf7f3d5b8a57d2b3065be92604a4a96cfa7187
- EVAL.md: d2428f0e905e9c46002af4745662d814c6ab20197534b47eade9154b72b0b8ef

## Measured v1 numbers (verified by a fresh rules-only run, 2026-12-04)

Run saved as runs/results-2026-12-04T070852Z.json.

- Dev rules-only: 40 cases, 45 gold spans, recall 0.844, precision 1.0 (tp=38, fp=0, fn=7), residual leaks 7, round-trip 40/40.
- Holdout rules-only: 10 cases, 15 gold spans, recall 0.867, precision 1.0 (tp=13, fp=0, fn=2), residual leaks 2, round-trip 10/10.
- Residual leaks total 9, all bare person names: Aarav Sharma, Arjun Gupta, Divya Khan, Kavya Reddy, Kiran Joshi, Meera Patel, Priya Nair, Rohan Mehta.
- FPE mode round-trip 50/50; combined round-trip 100/100 across both modes.
- FPE fixtures: 12/12 round-trip, 12/12 format preserved; NIST FF3 vector matches.
- Vault deterministic, lookup round-trip holds; audit log verifies, tamper detected (bad seq 101 in this run).
- Model leg not measured in this rules-only archive run; the frozen v1 model-leg numbers (rules-plus-model recall 1.0, precision 1.0, leaks 0) are those recorded in EVAL.md / README.md from the 24 Nov 2026 demo run.

## Amendments

(none)

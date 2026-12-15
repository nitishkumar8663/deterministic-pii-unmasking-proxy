# Freeze record

Version: v2
Frozen: 2026-12-04T07:13:08Z
Cases: 100 (70 dev / 30 holdout)
SHA-256: 9b3c62a02f0552f2cb7936e415ef12c32d4d04d4de20e14a67a110e2dd1ca35b
Files hashed: pii_proxy/dataset.py, pii_proxy/eval.py, EVAL.md
Pass threshold: dev rules-only recall >= 0.80, precision >= 0.95; holdout rules-only recall >= 0.80, precision >= 0.90; rules-plus-model recall/precision >= 0.90; residual leaks 16 (bare person names); round-trip 200 of 200

## How the hash was computed

sha256sum over the concatenation of the three files in this order:
pii_proxy/dataset.py, pii_proxy/eval.py, EVAL.md.

Per-file hashes at freeze time:
- pii_proxy/dataset.py: 26ebfc5b194a834b217c2aeaf4cb3cd87ea308dc79a3f1b41d40cf55ed2e2641
- pii_proxy/eval.py: 08e7612d7ab3b9ecac5571ffd4bf7f3d5b8a57d2b3065be92604a4a96cfa7187
- EVAL.md: 51d4502e5476c209ef465166b48e05d00e77af57984656d97925130baa8605c5

## Measured v2 numbers (rules-only dry run on the frozen set, 2026-12-04)

Official frozen run (rules-only and model leg) is saved under eval/runs/.

- Dev rules-only: 70 cases, 84 gold spans, recall 0.869, precision 1.0 (tp=73, fp=0, fn=11), residual leaks 11, round-trip 70/70.
- Holdout rules-only: 30 cases, 42 gold spans, recall 0.881, precision 1.0 (tp=37, fp=0, fn=5), residual leaks 5, round-trip 30/30.
- Residual leaks total 16, all bare person names. Distinct leaked values (12): Aarav Sharma, Arjun Gupta, Divya Khan, Imran Ali, Kavya Reddy, Kiran Joshi, Meera Patel, Nikhil Chopra, Priya Nair, Rohan Mehta, Sara Das, Tara Kapoor.
- FPE mode round-trip 100/100; combined round-trip 200/200 across both modes.
- FPE fixtures: 12/12 round-trip, 12/12 format preserved; NIST FF3 vector matches.
- Vault deterministic, lookup round-trip holds; audit log verifies, tamper detected.

## Official frozen run

- File: eval/runs/results-2026-12-04T071336Z.json (rules-only plus
  model leg, gemma3:4b-it-q8_0 via Ollama, run under the Spark
  resource manager).
- Rules-only numbers in the run match the dry run above exactly
  (dev recall 0.869, holdout recall 0.881, leaks 16, round-trip
  200/200).
- Rules-plus-model: recall 1.0, precision 0.992 (tp=126, fp=1,
  fn=0), residual leaks 0, over 35 residual cases, 0 model errors.
  The single false positive is the model returning "Leeds" as an
  ADDRESS on D54 ("Imran Ali lives in Leeds, postcode LS1 4DY").
- Model latency in the official run: mean 1199.587 ms, p50 344.672 ms,
  max 6682.227 ms per message. The max is the cold first call while
  the model loaded into Ollama; the demo re-run with the model warm
  measured mean 434.358 ms, p50 191.158 ms, max 1692.63 ms.
- FPE fixtures 12/12 round-trip, 12/12 format preserved; NIST FF3
  vector matches; vault deterministic, 118 tokens stored; audit log
  435 entries, verifies, tamper detected (bad seq 218).

## Amendments

(none)

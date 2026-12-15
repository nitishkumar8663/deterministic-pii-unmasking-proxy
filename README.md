# Deterministic PII Unmasking Proxy

The PII unmasking proxy:
middleware swapping SSNs and credit cards for UUIDs pre-inference
and restoring them post-generation, with immutable audit logs.

## What this is

A Python library (`pii_proxy`) that sits between the caller and any
outbound model call. The pre-flight proxy redacts PII and secrets
from the text, swaps each value for a deterministic UUID token (or,
for card numbers and SSNs, a format-preserving ciphertext), vaults
the mapping, and writes an audit entry. Only the redacted text
leaves the box. The post-flight proxy restores every token it
recognises in the reply to the original value and writes an audit
entry. A dispatcher wrapper (`DispatcherClient`) runs both legs
around the Spark tier-1 dispatcher (POST /dispatch on
127.0.0.1:18791): every outbound call passes the pre-flight proxy,
every inbound reply passes the post-flight proxy.

The vault is the protection boundary. Tokens are deterministic
UUIDv5 values, so the same value always maps to the same token and
co-reference survives redaction. Original values are stored
Fernet-encrypted in SQLite, under a key kept in a separate file
with mode 0600. The audit log is append-only JSONL with a SHA-256
hash chain: each entry carries the previous entry's hash, so any
alteration, deletion or reordering is detected by verification.
No PII value ever enters the log, only token ids, entity types,
counts and latencies.

## What is new versus what is reused

Reused, not rebuilt:

- **Redaction rules (P01-P12) and the synthetic test set, from
  the edge-to-cloud PII split**: the deterministic pattern layer (email, UK
  phone, postcode, sort code, account number, IBAN, card number
  with Luhn, NHS number, passport, date of birth, introduced
  person names), the 40-case dev set with gold spans by
  construction, and the recall/precision plus residual-leak scorer.
- **Secret patterns (R14), from the inter-agent sanitization proxy**:
  private-key blocks, AWS keys, GitHub tokens, Slack tokens, Stripe
  keys, OpenAI keys, JWTs, Bearer tokens, secret assignments.
  Adapted here from replacements to spans, so a secret is vaulted
  behind a UUID token like any PII value.
- **Model-leg shape, from the edge-to-cloud PII split**: the local SLM
  (gemma3:4b-it-q8_0 via Ollama) is asked for spans the rules
  missed, can only add spans, never removes a rules span, and
  garbage output contributes nothing.

New in this project:

- **Token vault** (`pii_proxy/vault.py`): deterministic UUIDv5 per
  (entity, value), SQLite, Fernet-encrypted values, separate key
  file. The same table holds the FPE leg, where the token is the
  ciphertext itself.
- **Pre-flight and post-flight proxies** (`pii_proxy/proxy.py`):
  redact before the call leaves the box, unmask on the way back,
  with per-leg latency recorded and audited.
- **Format-preserving encryption leg** (`pii_proxy/fpe.py`): FF3
  over radix 10 (pip package `ff3`, verified against the NIST FF3
  test vector), digits encrypted, separators kept in place, so a
  card number still looks like a card number downstream.
- **Append-only audit log with a hash chain**
  (`pii_proxy/audit.py`): SHA-256 chained JSONL, verify detects a
  tampered or deleted entry and reports its sequence number.
- **Dispatcher wrapper** (`pii_proxy/dispatcher.py`): redact,
  dispatch, unmask in one call. Fail closed: a dispatcher failure
  raises instead of sending raw text.
- **SSN pattern (P13) and a 30-case holdout set** (42 gold spans),
  including the SSN cases the reused set lacks and seven negatives
  that must not fire.

## The pipeline

One text goes through, in order:

1. **Rules layer** (`patterns.py`, P01-P13) plus **secrets layer**
   (`secrets.py`, R14): deterministic spans, always run. Secrets
   win on ties, longest match wins otherwise.
2. **Model leg** (optional, gemma3:4b-it-q8_0): asked for spans
   the rules missed, as JSON `{"text", "type"}` items. Spans are
   text-anchored: the model returns the exact substring and the
   parser locates it in the original text. Offset items are
   accepted as a fallback. See "Why text-anchored" below.
3. **Tokenisation**: each span value becomes a UUID token from the
   vault, or an FF3 ciphertext when FPE mode is on for that entity
   (card numbers and SSNs). The same value always gets the same
   token, in every session.
4. **Post-flight**: UUID tokens in the reply are looked up in the
   vault and restored; known FPE ciphertexts are decrypted the
   same way. Unknown tokens are left alone.

## Why text-anchored

The first model leg asked for character offsets, as the edge-to-cloud PII split
did with a larger model. Measured on this box, gemma3:4b names the
right entities but reports offsets that are wrong, sometimes
wildly (for example PERSON at (0, 10) for a name that starts at
offset 8, or an empty list for a plain "X called" sentence). The
offset leg scored recall 0.917 with 5 residual leaks. Switching
the prompt to return the exact substring, plus two few-shot
examples, fixed the offsets entirely: the probe then found all 9
bare names with exact spans. One prompt sentence was added after
error analysis on the first holdout run (a name that also appears
inside an email address was returned as the email only); the
sentence is general, not case-specific, and the sequence is
recorded here so the holdout history is honest: offset leg 5
leaks, text-anchored leg 1 leak, plus the sentence, final leg 0
leaks. The holdout was not re-written at any point.

## What the numbers say

See `demo/evidence.txt` for the demo transcript, and `EVAL.md`
for the frozen sets and thresholds. Headlines from the frozen
eval run on the Spark, 4 Dec 2026 (results in
`eval/runs/results-2026-12-04T071336Z.json`), confirmed by the
demo re-run:

- **Rules-only, dev set** (70 cases, 84 gold spans): recall
  0.869, precision 1.0 (tp=73, fp=0, fn=11). The original 40-case
  set still measures 0.844, identical to the edge-to-cloud PII split's published
  rules-only numbers, as expected: same rules. All 11 misses on
  the 70-case set are bare person names, the known rules gap.
- **Rules-only, holdout set** (30 cases, 42 gold spans): recall
  0.881, precision 1.0 (tp=37, fp=0, fn=5).
- **Rules-only residual leaks**: 16, all bare person names, the
  known rules gap (the rules layer cannot see a name with no
  introduction; that is the model leg's job). No structured PII
  of any kind leaked.
- **Rules plus model (gemma3:4b-it-q8_0)**: recall 1.0, precision
  0.992 (tp=126, fp=1, fn=0) over dev plus holdout, residual leaks 0.
  The single false positive is the model returning "Leeds" as an
  ADDRESS on D54 ("Imran Ali lives in Leeds, postcode LS1 4DY");
  no false positive on any no-PII case. Model latency over the
  35 residual cases: mean 1,199.6 ms, p50 344.7 ms, max 6,682.2 ms
  per message (the max is the cold first call while the model
  loaded), 0 model errors. The warm demo re-run measured mean
  434.4 ms, p50 191.2 ms, max 1,692.6 ms.
- **FPE mode**: same recall and precision as UUID mode on both
  sets, residual leaks the same 16 bare names, round-trip 200 of
  200 across both modes.
- **FPE fixtures**: 12 of 12 round-trip, 12 of 12 format
  preserved (6 cards, 6 SSNs); NIST FF3 test vector matches.
- **Vault**: deterministic (same value, same token, across
  sessions), lookup round-trip holds, 118 tokens stored in the
  eval run, no plaintext in the database file.
- **Audit log**: 435 entries in the eval run, verifies clean;
  a tampered copy (one entry altered) is detected at the right
  sequence number (bad seq 218).
- **Latency**: rules-only pre-flight p50 1.025 ms (dev) and 0.667 ms
  (holdout) per message, post-flight unmask p50 0.034 ms (dev) and
  0.046 ms (holdout) per message. The demo re-run measured
  pre-flight p50 1.162 ms (dev) and 1.091 ms (holdout),
  post-flight 0.033 ms and 0.042 ms.
- **Live dispatcher probe**: one real call through
  `DispatcherClient` to :18791 (route full,
  reason full-model-qwen3-chatter). The redacted prompt
  went out, the reply "4" came back with no tokens to restore and
  no raw PII in it. The mock wrap in the demo restores 5 of 5
  tokens exactly.

Known limits, stated plainly:

- The synthetic sets are template-shaped and small. Recall on
  wild free text will be lower; these numbers are a floor, not a
  guarantee.
- Deterministic UUID tokens are pseudonymous, not anonymous:
  anyone holding a token and a candidate value can recompute the
  token, so the vault file and its key are the protection boundary
  and never leave the box.
- The model leg trusts the model's returned substrings. A
  substring must occur verbatim in the original text to count,
  which bounds the damage, but a wrong substring still shows up
  as a false positive in the metric.
- The dispatcher wrapper is client-side. It does not change the
  live dispatcher, and it cannot protect a caller that bypasses
  it and posts raw text directly.
- FPE needs 6 to 56 digits (FF3 radix-10 limits). Short codes
  are rejected rather than encrypted.

## Usage

```python
import os
from pii_proxy import TokenVault, AuditLog, FormatPreserving
from pii_proxy import PreFlightProxy, PostFlightProxy, DispatcherClient

vault = TokenVault("vault.db")
audit = AuditLog("audit.jsonl")
fpe = FormatPreserving.load_or_create("fpe.key")
pre = PreFlightProxy(vault, audit, fpe=fpe,
                     fpe_entities={"CARD_NO", "SSN"})
post = PostFlightProxy(vault, audit, fpe=fpe)

red = pre.redact("My card is 4111 1111 1111 1111.")
print(red.redacted)   # card is now format-preserving ciphertext
print(post.unmask(red.redacted).restored)  # original text back

client = DispatcherClient(pre, post)
result = client.call("Hi, my name is Aarav Sharma. What is 2+2?")
print(result["restored_reply"])
```

CLI:

```bash
python3 -m pii_proxy eval               # frozen eval, rules-only
python3 -m pii_proxy eval --model       # plus the gemma3:4b leg
python3 -m pii_proxy verify-log audit.jsonl
```

## Run the demo and tests

```bash
python3 -m unittest discover -s tests -v   # 85 tests, stdlib only
python3 demo/demo.py                       # frozen eval + worked example
python3 demo/demo.py --model --live-dispatcher
```

The demo writes `demo/evidence.txt` (measured numbers) and keeps
`demo/audit.jsonl` (the demo run's audit log: token ids only, no
PII values). Its temporary vault and keys are deleted when it
finishes. `demo/probe_model.py` is the diagnostic used to inspect
the model leg's raw replies; it is not part of the eval.

## Layout

```
pii_proxy/          library: patterns.py (P01-P13), secrets.py (R14),
                    dataset.py (dev + holdout sets), metrics.py,
                    vault.py, fpe.py, audit.py, model_leg.py,
                    proxy.py, dispatcher.py, eval.py, __main__.py
demo/               demo.py + evidence.txt + audit.jsonl,
                    probe_model.py (model-leg diagnostic)
tests/              test_patterns.py, test_secrets.py, test_vault.py,
                    test_fpe.py, test_audit.py, test_proxy.py,
                    test_dispatcher.py, test_metrics.py,
                    test_model_leg.py, test_dataset.py, test_eval.py
EVAL.md             frozen eval case + pass thresholds
eval/               FROZEN.md (v2 freeze record), v1/ (v1 archive:
                    dataset.py, EVAL.md, FROZEN.md, runs/), runs/
                    (frozen-eval result JSON)
pyproject.toml      setuptools; dependencies: cryptography, ff3
```

## Version

0.1.0. Tested on the Spark (Python 3.12.3). Depends on
`cryptography` and `ff3` (both installed on the box; `ff3` pulls
in `pycryptodome`). Everything else is stdlib.

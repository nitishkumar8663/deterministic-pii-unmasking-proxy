# EVAL.md - Deterministic PII Unmasking Proxy

Frozen eval case for the deterministic PII unmasking proxy. Written before any proxy code.
Thresholds agreed in writing here; code is built to them, not the
other way round. All PII values below are invented. No real person's
data appears anywhere.

## Frozen sets

### Dev set: 40 cases, 45 gold spans

The synthetic set from the edge-to-cloud PII split, reused verbatim. Templates and gold spans by construction are
in `pii_proxy/dataset.py` (`DEV_CASES`). Entity types: PERSON, EMAIL,
PHONE_UK, POSTCODE_UK, SORT_CODE, ACCOUNT_NO, IBAN, CARD_NO, NHS_NO,
PASSPORT_UK, DOB. The set includes 8 no-PII negatives. The edge-to-cloud PII split
measured rules-only recall 0.844 and precision 1.0 on this set; this
project must at least match that floor, since it reuses the same
rules layer plus one new pattern.

### Holdout set: 10 cases, 15 gold spans (frozen, written 24 Nov 2026)

New cases, never used to tune the patterns. In
`pii_proxy/dataset.py` (`HOLDOUT_CASES`).

| # | Text (slots filled) | Gold spans |
|---|---|---|
| H1 | My SSN is 123-45-6789. | SSN 123-45-6789 |
| H2 | SSN 078-05-1120 and card 4242 4242 4242 4242. | SSN, CARD_NO |
| H3 | Call Divya Khan on 07700 900999, her card is 5555 5555 5555 4444. | PERSON (bare), PHONE_UK, CARD_NO |
| H4 | My card 378282246310005 expires 12/28. | CARD_NO (15-digit Amex) |
| H5 | Passport 999888777, born 05/05/1975, SSN 078-05-1120. | PASSPORT_UK, DOB, SSN |
| H6 | Order number 123456789 arrived today. | none (9-digit run, no passport word) |
| H7 | The meeting is on 30/08/1994, bring the slides. | none (date, no birth word) |
| H8 | My sort code is 12-34-56. | SORT_CODE |
| H9 | Kiran Joshi emailed from kiran.joshi@example.com about the refund. | PERSON (bare), EMAIL |
| H10 | IBAN FR1420041010050500013M02606 and NHS 943 476 5870. | IBAN, NHS_NO |

Expected rules-only result on holdout: 13 of 15 found, 2 missed
(the two bare person names, H3 and H9), 0 false positives.
Rules-only recall 0.867, precision 1.0.

## Pass thresholds

| Check | Threshold |
|---|---|
| Dev rules-only recall | >= 0.80 |
| Dev rules-only precision | >= 0.95 |
| Holdout rules-only recall | >= 0.80 |
| Holdout rules-only precision | >= 0.90 |
| Rules plus model recall, dev plus holdout | >= 0.90 |
| Rules plus model precision, dev plus holdout | >= 0.90 |
| Residual PII in cloud-bound payloads, rules-only (dev plus holdout, UUID mode) | 9 gold values, all bare person names (the known rules gap: the rules layer cannot see a name with no introduction, that is the model leg's job) |
| Residual PII in cloud-bound payloads, rules plus model (dev plus holdout) | 0 gold values |
| Round-trip: unmask(redact(text)) equals original text, all 50 cases, both modes | 100 of 100 (50 UUID mode, 50 FPE mode) |
| Vault determinism: same value, same token, across sessions | 100 percent |
| Vault lookup round-trip, all tokenised values | 100 percent |
| FPE round-trip on the fixture set (6 cards, 6 SSNs) | 6 of 6 each, format preserved |
| Audit log verifies its own hash chain | pass |
| Tampered audit log (one entry altered, one entry deleted) | detected, bad sequence reported |
| Rules-only pre-flight latency, p50 per message | < 5 ms |
| Post-flight unmask latency, p50 per message | < 5 ms |

## Model leg measurement rule

The model (gemma3:4b-it-q8_0 via Ollama) can only add spans, never
remove a rules span. So the rules-plus-model metric is measured on
the residual subset: every case where rules-only missed gold, plus
every no-PII case (to catch model false positives). Cases where
rules-only already found everything keep their rules-only spans.
Model latency per message is reported as a measured number with no
threshold. If Ollama or the model is unreachable, the model leg is
reported as not measured, and the rules-only numbers still stand.

## FPE fixture set

Cards (all Luhn-valid test numbers, no real cards):
4111111111111111, 5500000000000004, 378282246310005,
4242424242424242, 6011111111111117, 3530111333300000.
SSNs (example numbers, not issued to anyone):
123-45-6789, 078-05-1120, 219-09-9999, 001-01-0001, 666-06-6666,
900-80-0001.
Format preserved means: same length, same separator positions,
digits only where digits were. The FF3 implementation must also
pass the NIST FF3 test vector (AES-128 key
EF4359D8D580AA4F7F036D6F04FC6A94, tweak D8E7920AFA330A73,
plaintext 890121234567890000, ciphertext 750918814058654607).

## Scorer

`pii_proxy/metrics.py`: overlap-based recall and precision per
entity type plus micro-averaged overall, and a residual-leak scan
that ignores spaces and dashes in numbers. A predicted span counts
as a hit when it overlaps a gold span of the same type.

## What this eval does not prove

The synthetic sets are template-shaped and small. Recall on wild
free text will be lower; these numbers are a floor, not a guarantee.
Bare person names are the known gap in the rules layer (the model
leg's job). Deterministic UUID tokens are pseudonymous, not
anonymous: anyone holding a token and a candidate value can recompute
the token, so the vault and its key are the protection boundary and
never leave the box.

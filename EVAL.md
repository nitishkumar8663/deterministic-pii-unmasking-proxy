# EVAL.md - Deterministic PII Unmasking Proxy

Frozen eval case for the deterministic PII unmasking proxy. Written before any proxy code.
Thresholds agreed in writing here; code is built to them, not the
other way round. All PII values below are invented. No real person's
data appears anywhere.

## Frozen sets

### Dev set: 70 cases, 84 gold spans

The synthetic set from the edge-to-cloud PII split, reused verbatim
(40 cases, 45 gold spans), plus 30 cases appended for v2 (D41-D70).
Templates and gold spans by construction are
in `pii_proxy/dataset.py` (`DEV_CASES`). Entity types: PERSON, EMAIL,
PHONE_UK, POSTCODE_UK, SORT_CODE, ACCOUNT_NO, IBAN, CARD_NO, NHS_NO,
PASSPORT_UK, DOB, SSN. The set includes 13 no-PII negatives. The edge-to-cloud PII split
measured rules-only recall 0.844 and precision 1.0 on the original 40-case set; this
project must at least match that floor, since it reuses the same
rules layer plus one new pattern. Measured rules-only on the full
70-case dev set (v2): recall 0.869, precision 1.0 (tp=73, fp=0, fn=11);
all 11 misses are bare person names, the known rules gap.

### Holdout set: 30 cases, 42 gold spans (frozen, written 24 Nov 2026, extended 4 Dec 2026)

New cases, never used to tune the patterns. In
`pii_proxy/dataset.py` (`HOLDOUT_CASES`). H1-H10 were written 24 Nov 2026;
H11-H30 were added for v2 as new templates, not copies of dev templates.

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
| H11 | SSN 219-09-9999 is on the application. | SSN 219-09-9999 |
| H12 | Her SSN 666-06-6666, card 3530 1113 3330 0000. | SSN, CARD_NO |
| H13 | Sara Das rang about the refund. | PERSON (bare) |
| H14 | Born 11/11/1977, card 6011 1111 1111 1117. | DOB, CARD_NO |
| H15 | The claim number 123456789 is still open. | none (9-digit run, no passport word) |
| H16 | Passport 246813579 for Imran Ali. | PASSPORT_UK, PERSON (bare) |
| H17 | Call me on 07700 900777, my NHS is 943 476 2468. | PHONE_UK, NHS_NO |
| H18 | My email is tara.kapoor@workmail.co.uk, postcode G1 1AA. | EMAIL, POSTCODE_UK |
| H19 | Sort 65-43-21 and account 13572468 for the refund. | SORT_CODE, ACCOUNT_NO |
| H20 | DOB 09/09/1969, NHS 943 476 1357, SSN 900-80-0001. | DOB, NHS_NO, SSN |
| H21 | The delivery is due 12/06/2026, no signature needed. | none (date, no birth word) |
| H22 | Nikhil Chopra emailed about the invoice. | PERSON (bare) |
| H23 | IBAN GB15WEST12345698765432 and card 4242 4242 4242 4242. | IBAN, CARD_NO |
| H24 | My name is Tara Kapoor, SSN 123-45-6789. | PERSON (introduced), SSN |
| H25 | Phone 020 7946 0888 and postcode E1 6AN. | PHONE_UK, POSTCODE_UK |
| H26 | Order total 129.99, reference 12345678. | none (8-digit run, no account word) |
| H27 | Mrs Sara Das phoned the office. | PERSON (introduced) |
| H28 | Card 5500 0000 0000 0004 expires 03/29, SSN 078-05-1120. | CARD_NO, SSN |
| H29 | The invoice total is 250.00 for five items. | none (invoice total) |
| H30 | Please transfer 100 pounds to the usual account today. | none (account word, no 8-digit run) |

Expected rules-only result on holdout: 37 of 42 found, 5 missed
(the bare person names, H3, H9, H13, H16 and H22), 0 false positives.
Rules-only recall 0.881, precision 1.0.

## Pass thresholds

| Check | Threshold |
|---|---|
| Dev rules-only recall | >= 0.80 |
| Dev rules-only precision | >= 0.95 |
| Holdout rules-only recall | >= 0.80 |
| Holdout rules-only precision | >= 0.90 |
| Rules plus model recall, dev plus holdout | >= 0.90 |
| Rules plus model precision, dev plus holdout | >= 0.90 |
| Residual PII in cloud-bound payloads, rules-only (dev plus holdout, UUID mode) | 16 gold values, all bare person names (the known rules gap: the rules layer cannot see a name with no introduction, that is the model leg's job) |
| Residual PII in cloud-bound payloads, rules plus model (dev plus holdout) | 0 gold values |
| Round-trip: unmask(redact(text)) equals original text, all 100 cases, both modes | 200 of 200 (100 UUID mode, 100 FPE mode) |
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

## v2 (4 Dec 2026)

30 dev cases (D41-D70) and 20 holdout cases (H11-H30) added, taking
the frozen set from 50 cases (40 dev / 10 holdout) to 100 cases
(70 dev / 30 holdout). Dev gold spans 45 to 84, holdout gold spans
15 to 42. Measured v2 rules-only: dev recall 0.869, precision 1.0
(tp=73, fp=0, fn=11); holdout recall 0.881, precision 1.0 (tp=37,
fp=0, fn=5); residual leaks 16, all bare person names; round-trip
200 of 200 across both modes. The v1 frozen set is archived under
`eval/v1/` (dataset.py, EVAL.md, FROZEN.md, runs/). Freeze record:
`eval/FROZEN.md`.

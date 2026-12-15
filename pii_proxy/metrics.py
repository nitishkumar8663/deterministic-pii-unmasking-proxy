"""Metrics for the unmasking proxy: recall, precision, residual leak.

Reused from the edge-to-cloud PII split,
`piisplit/metrics.py`, verbatim. Recall and precision are measured
per entity type against gold spans on the synthetic test set. A
predicted span counts as a hit when it overlaps a gold span of the
same type (character overlap, not exact match, because a placeholder
boundary may differ by a character).

The residual-leak check is the privacy claim: scan a cloud-bound
payload for any gold PII value. The claim is zero leaks, measured,
not asserted.
"""
from __future__ import annotations

import re


def _overlaps(a_start, a_end, b_start, b_end):
    return not (a_end <= b_start or a_start >= b_end)


def evaluate(predicted, gold):
    """predicted, gold: lists of (start, end, entity) tuples.

    Returns a dict: per-type (recall, precision, tp, fp, fn) plus
    overall micro-averaged recall/precision.
    """
    types = sorted({e for _s, _e, e in gold} | {e for _s, _e, e in predicted})
    result = {}
    tp_total = fp_total = fn_total = 0
    for etype in types:
        pred = [(s, e) for s, e, t in predicted if t == etype]
        gold_t = [(s, e) for s, e, t in gold if t == etype]
        matched_gold = set()
        tp = 0
        for ps, pe in pred:
            hit = None
            for gi, (gs, ge) in enumerate(gold_t):
                if gi not in matched_gold and _overlaps(ps, pe, gs, ge):
                    hit = gi
                    break
            if hit is not None:
                matched_gold.add(hit)
                tp += 1
        fp = len(pred) - tp
        fn = len(gold_t) - len(matched_gold)
        recall = tp / len(gold_t) if gold_t else 1.0
        precision = tp / len(pred) if pred else 1.0
        result[etype] = {
            "recall": round(recall, 3), "precision": round(precision, 3),
            "tp": tp, "fp": fp, "fn": fn,
        }
        tp_total += tp
        fp_total += fp
        fn_total += fn
    overall_recall = tp_total / (tp_total + fn_total) if (tp_total + fn_total) else 1.0
    overall_precision = tp_total / (tp_total + fp_total) if (tp_total + fp_total) else 1.0
    result["OVERALL"] = {
        "recall": round(overall_recall, 3),
        "precision": round(overall_precision, 3),
        "tp": tp_total, "fp": fp_total, "fn": fn_total,
    }
    return result


def residual_leak(payload, gold_values):
    """Scan a cloud-bound payload for any gold PII value.

    gold_values: iterable of original PII strings. Returns the list of
    values found verbatim in the payload (empty means zero leaks).
    Matching is case-insensitive and ignores spaces/dashes in numbers,
    so a reformatted phone number still counts as a leak.
    """
    def norm(s):
        return re.sub(r"[\s\-()]", "", s).lower()

    payload_norm = norm(payload)
    leaks = []
    for value in gold_values:
        if not value:
            continue
        if norm(value) in payload_norm:
            leaks.append(value)
    return leaks

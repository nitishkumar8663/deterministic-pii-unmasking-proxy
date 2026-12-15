"""Eval runner for the unmasking proxy (see EVAL.md).

Runs the frozen dev and holdout sets through the proxies in UUID
mode and in FPE mode, measures recall and precision, checks zero
residual PII in every cloud-bound payload, checks the round-trip,
runs the FPE fixture set, and verifies the audit log including a
tamper check. Optionally runs the model leg on the residual subset
(cases where rules-only missed gold, plus all no-PII cases) and
reports the rules-plus-model numbers.

Everything runs against a fresh vault and audit log in a work
directory. No value is written to the returned report except gold
values already present in the frozen dataset.
"""
from __future__ import annotations

import json
import os
import statistics
import tempfile
import time

from .audit import AuditLog
from .dataset import build_dataset, gold_values
from .fpe import NIST_CIPHERTEXT, NIST_KEY, NIST_PLAINTEXT, NIST_TWEAK, FormatPreserving
from .metrics import evaluate, residual_leak
from .model_leg import (
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    ModelLegError,
    merge_spans,
    query_model_spans,
)
from .patterns import find_spans
from .proxy import PostFlightProxy, PreFlightProxy
from .secrets import find_secret_spans
from .vault import TokenVault

FPE_FIXTURE_CARDS = [
    "4111111111111111", "5500000000000004", "378282246310005",
    "4242424242424242", "6011111111111117", "3530111333300000",
]
FPE_FIXTURE_SSNS = [
    "123-45-6789", "078-05-1120", "219-09-9999",
    "001-01-0001", "666-06-6666", "900-80-0001",
]


def _percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(pct / 100.0 * len(ordered)))
    return round(ordered[index], 3)


def _run_split(cases, pre, post):
    """Run one split through the proxies. Returns per-case results."""
    results = []
    for case in cases:
        text = case["text"]
        redaction = pre.redact(text, use_model=False)
        predicted = [(s.start, s.end, s.entity) for s in redaction.spans]
        unmasking = post.unmask(redaction.redacted)
        leaks = residual_leak(redaction.redacted, gold_values(case))
        results.append({
            "text": text,
            "gold": [tuple(g) for g in case["gold"]],
            "predicted": predicted,
            "redacted": redaction.redacted,
            "round_trip_ok": unmasking.restored == text,
            "leaks": leaks,
            "pre_latency_ms": redaction.latency_ms,
            "post_latency_ms": unmasking.latency_ms,
            "model_error": False,
        })
    return results


def _rebuild(text, spans, pre):
    """Rebuild redacted text from spans, vaulting each value."""
    out = []
    pos = 0
    for span in spans:
        value = text[span.start:span.end]
        if pre.fpe is not None and span.entity in pre.fpe_entities:
            token = pre.fpe.encrypt_digits(value)
            pre.vault.tokenize_fpe(span.entity, token, value)
        else:
            token = pre.vault.tokenize(span.entity, value)
        out.append(text[pos:span.start])
        out.append(token)
        pos = span.end
    out.append(text[pos:])
    return "".join(out)


def _summarise(results):
    predicted = [p for r in results for p in r["predicted"]]
    gold = [g for r in results for g in r["gold"]]
    metrics = evaluate(predicted, gold)
    leaks = [leak for r in results for leak in r["leaks"]]
    return {
        "cases": len(results),
        "gold_spans": len(gold),
        "metrics": metrics,
        "residual_leaks": len(leaks),
        "leaked_values": sorted(set(leaks)),
        "round_trip_ok": sum(1 for r in results if r["round_trip_ok"]),
        "pre_latency_ms": {
            "mean": round(statistics.mean(
                [r["pre_latency_ms"] for r in results]), 3),
            "p50": _percentile(
                [r["pre_latency_ms"] for r in results], 50),
            "max": round(max(
                [r["pre_latency_ms"] for r in results]), 3),
        },
        "post_latency_ms": {
            "mean": round(statistics.mean(
                [r["post_latency_ms"] for r in results]), 3),
            "p50": _percentile(
                [r["post_latency_ms"] for r in results], 50),
            "max": round(max(
                [r["post_latency_ms"] for r in results]), 3),
        },
    }


def _fpe_fixtures(fpe):
    """Round-trip and format checks on the FPE fixture set."""
    checked = []
    for value in FPE_FIXTURE_CARDS + FPE_FIXTURE_SSNS:
        encrypted = fpe.encrypt_digits(value)
        decrypted = fpe.decrypt_digits(encrypted)
        same_shape = (
            len(encrypted) == len(value)
            and all((a == b) if not a.isdigit() else b.isdigit()
                    for a, b in zip(value, encrypted))
            and encrypted != value)
        checked.append({
            "value": value,
            "encrypted": encrypted,
            "round_trip_ok": decrypted == value,
            "format_ok": same_shape,
        })
    return {
        "checked": len(checked),
        "round_trip_ok": sum(1 for c in checked if c["round_trip_ok"]),
        "format_ok": sum(1 for c in checked if c["format_ok"]),
        "failures": [c for c in checked
                     if not (c["round_trip_ok"] and c["format_ok"])],
    }


def _nist_vector_check():
    fpe = FormatPreserving(NIST_KEY, NIST_TWEAK)
    encrypted = fpe.encrypt_digits(NIST_PLAINTEXT)
    return {
        "expected": NIST_CIPHERTEXT,
        "got": encrypted,
        "match": encrypted == NIST_CIPHERTEXT,
        "round_trip_ok": (
            fpe.decrypt_digits(encrypted) == NIST_PLAINTEXT),
    }


def run_eval(workdir=None, use_model=False, model=None,
             base_url=None, timeout=120):
    """Run the full frozen eval. Returns a JSON-serialisable report."""
    workdir = workdir or tempfile.mkdtemp(prefix="pii-proxy-eval-")
    model = model or DEFAULT_MODEL
    base_url = base_url or DEFAULT_BASE_URL
    os.makedirs(workdir, exist_ok=True)
    vault = TokenVault(os.path.join(workdir, "vault.db"))
    audit = AuditLog(os.path.join(workdir, "audit.jsonl"))
    fpe = FormatPreserving.load_or_create(
        os.path.join(workdir, "fpe.key"))
    pre = PreFlightProxy(vault, audit, fpe=fpe,
                         fpe_entities=frozenset())
    post = PostFlightProxy(vault, audit, fpe=fpe)
    pre_fpe = PreFlightProxy(vault, audit, fpe=fpe,
                            fpe_entities=frozenset({"CARD_NO", "SSN"}))
    post_fpe = PostFlightProxy(vault, audit, fpe=fpe)

    dataset = build_dataset()
    dev = [c for c in dataset if c["split"] == "dev"]
    holdout = [c for c in dataset if c["split"] == "holdout"]

    dev_results = _run_split(dev, pre, post)
    hold_results = _run_split(holdout, pre, post)
    report = {
        "dev_rules_only": _summarise(dev_results),
        "holdout_rules_only": _summarise(hold_results),
        "fpe_mode": {},
        "model_leg": {"measured": False},
        "fpe_fixtures": _fpe_fixtures(fpe),
        "nist_vector": _nist_vector_check(),
        "vault": {},
        "audit": {},
    }

    # FPE mode: same sets, card numbers and SSNs as ciphertext.
    dev_fpe = _run_split(dev, pre_fpe, post_fpe)
    hold_fpe = _run_split(holdout, pre_fpe, post_fpe)
    report["fpe_mode"] = {
        "dev": _summarise(dev_fpe),
        "holdout": _summarise(hold_fpe),
    }

    # Model leg on the residual subset (EVAL.md rule): cases where
    # rules-only missed gold, plus all no-PII cases.
    if use_model:
        residual = []
        for results in (dev_results, hold_results):
            for result in results:
                gold = result["gold"]
                predicted = result["predicted"]
                missed = len(gold) - len(
                    {g for g in gold
                     if any(p[0] < g[1] and g[0] < p[1]
                            and p[2] == g[2] for p in predicted)})
                if missed > 0 or not gold:
                    residual.append(result)
        model_results = []
        model_errors = 0
        model_latencies = []
        for result in residual:
            text = result["text"]
            base_spans = _merge_secret_spans(text, find_spans(text))
            started = time.perf_counter()
            try:
                model_spans = query_model_spans(
                    text, model=model, base_url=base_url, timeout=timeout)
            except ModelLegError:
                # One retry: the first call can time out while the
                # model is still loading into Ollama. A second
                # failure counts as an error for this case.
                try:
                    model_spans = query_model_spans(
                        text, model=model, base_url=base_url,
                        timeout=timeout)
                except ModelLegError:
                    model_spans = []
                    model_errors += 1
            model_latencies.append(
                (time.perf_counter() - started) * 1000.0)
            merged = merge_spans(base_spans, model_spans)
            redacted = _rebuild(text, merged, pre)
            unmasking = post.unmask(redacted)
            leaks = residual_leak(redacted, gold_values(
                {"text": text, "gold": result["gold"]}))
            model_results.append({
                "text": text,
                "gold": result["gold"],
                "predicted": [(s.start, s.end, s.entity)
                              for s in merged],
                "redacted": redacted,
                "round_trip_ok": unmasking.restored == text,
                "leaks": leaks,
                "pre_latency_ms": 0.0,
                "post_latency_ms": 0.0,
                "model_error": model_errors > 0,
            })
        # Combined metrics: model-leg results replace the rules-only
        # results for the residual cases, the rest stay rules-only.
        # If every model call errored, the leg was not measured at
        # all: report that honestly instead of relabelling the
        # rules-only numbers.
        all_errored = bool(residual) and model_errors >= len(residual)
        combined = None
        if not all_errored:
            combined = []
            residual_texts = {r["text"] for r in model_results}
            for result in dev_results + hold_results:
                if result["text"] in residual_texts:
                    combined.append(next(
                        m for m in model_results
                        if m["text"] == result["text"]))
                else:
                    combined.append(result)
        report["model_leg"] = {
            "measured": not all_errored,
            "model": model,
            "residual_cases": len(residual),
            "model_errors": model_errors,
            "model_latency_ms": {
                "mean": round(statistics.mean(model_latencies), 3)
                if model_latencies else 0.0,
                "p50": _percentile(model_latencies, 50),
                "max": round(max(model_latencies), 3)
                if model_latencies else 0.0,
            },
            "combined": _summarise(combined) if combined is not None else None,
        }

    # Vault determinism: reopen and re-tokenise a known value.
    vault.close()
    vault2 = TokenVault(os.path.join(workdir, "vault.db"))
    first = vault2.tokenize("EMAIL", "aarav.sharma@example.com")
    second = vault2.tokenize("EMAIL", "aarav.sharma@example.com")
    other = vault2.tokenize("EMAIL", "kavya@example.com")
    looked_up = vault2.lookup(first)
    report["vault"] = {
        "tokens_stored": vault2.count(),
        "deterministic": first == second,
        "distinct_values_distinct_tokens": first != other,
        "lookup_round_trip": looked_up == "aarav.sharma@example.com",
    }
    vault2.close()

    # Audit: verify the real log, then verify a tampered copy.
    ok, bad_seq, count = audit.verify()
    tampered_path = os.path.join(workdir, "audit-tampered.jsonl")
    with open(audit.path, "r", encoding="utf-8") as src:
        lines = src.readlines()
    if lines:
        entry = json.loads(lines[len(lines) // 2])
        entry["counts"] = {"spans": 999}
        lines[len(lines) // 2] = json.dumps(entry, sort_keys=True) + "\n"
    with open(tampered_path, "w", encoding="utf-8") as dst:
        dst.writelines(lines)
    tampered_ok, tampered_bad, _n = AuditLog.verify_file(tampered_path)
    report["audit"] = {
        "entries": count,
        "verify_ok": ok,
        "verify_bad_seq": bad_seq,
        "tamper_detected": not tampered_ok,
        "tamper_bad_seq": tampered_bad,
        "log_path": audit.path,
    }
    return report


def _merge_secret_spans(text, spans):
    from .proxy import _merge_all
    return _merge_all(spans, find_secret_spans(text))

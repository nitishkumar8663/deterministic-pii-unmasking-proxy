"""Live demo for the deterministic PII unmasking proxy.

Runs the frozen eval (rules-only, plus the gemma3:4b model leg
with --model), shows one worked redaction end to end, wraps a
mock dispatcher call (and the live dispatcher with
--live-dispatcher), verifies the audit log and demonstrates tamper
detection, and writes the measured numbers to demo/evidence.txt.

Usage:
  python3 demo/demo.py [--model] [--live-dispatcher]

The demo deletes its temporary vault and keys when done. The audit
log (token ids only, no PII values) is kept as demo/audit.jsonl.
All PII values in this demo are invented.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from pii_proxy.audit import AuditLog  # noqa: E402
from pii_proxy.dispatcher import DispatcherClient, DispatcherError  # noqa: E402
from pii_proxy.eval import run_eval  # noqa: E402
from pii_proxy.fpe import FormatPreserving  # noqa: E402
from pii_proxy.proxy import PostFlightProxy, PreFlightProxy  # noqa: E402
from pii_proxy.vault import TokenVault  # noqa: E402

SAMPLE = ("Hi, my name is Aarav Sharma, email aarav.sharma@example.com, "
          "card 4111 1111 1111 1111, SSN 123-45-6789. "
          "api_key: hunter2hunter2.")

LIVE_PROMPT = ("Hi, my name is Aarav Sharma. "
               "What is 2 plus 2? Answer with the sum only.")


def make_mock_server():
    """A mock dispatcher that echoes the redacted text in its reply."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            text = payload.get("text") or ""
            body = json.dumps({
                "route": "echo", "action": None,
                "reply": "You said: " + text,
                "reason": "mock",
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def check_thresholds(report):
    """EVAL.md thresholds. Returns a list of (name, passed, detail)."""
    checks = []
    dev = report["dev_rules_only"]["metrics"]["OVERALL"]
    checks.append(("dev rules-only recall >= 0.80",
                   dev["recall"] >= 0.80, f"recall {dev['recall']}"))
    checks.append(("dev rules-only precision >= 0.95",
                   dev["precision"] >= 0.95,
                   f"precision {dev['precision']}"))
    hold = report["holdout_rules_only"]["metrics"]["OVERALL"]
    checks.append(("holdout rules-only recall >= 0.80",
                   hold["recall"] >= 0.80, f"recall {hold['recall']}"))
    checks.append(("holdout rules-only precision >= 0.90",
                   hold["precision"] >= 0.90,
                   f"precision {hold['precision']}"))
    leaks = (report["dev_rules_only"]["residual_leaks"]
             + report["holdout_rules_only"]["residual_leaks"])
    leaked_values = set(
        report["dev_rules_only"]["leaked_values"]
        + report["holdout_rules_only"]["leaked_values"])
    expected_leaks = {"Meera Patel", "Priya Nair", "Arjun Gupta",
                      "Rohan Mehta", "Divya Khan", "Aarav Sharma",
                      "Kavya Reddy", "Kiran Joshi", "Nikhil Chopra",
                      "Sara Das", "Imran Ali", "Tara Kapoor"}
    checks.append(("rules-only residual leaks are the known bare-name "
                   "gap (16, UUID mode, all bare person names)",
                   leaks == 16 and leaked_values == expected_leaks,
                   f"leaks {leaks}: {sorted(leaked_values)}"))
    round_trips = (report["dev_rules_only"]["round_trip_ok"]
                   + report["holdout_rules_only"]["round_trip_ok"]
                   + report["fpe_mode"]["dev"]["round_trip_ok"]
                   + report["fpe_mode"]["holdout"]["round_trip_ok"])
    checks.append(("round-trip unmask equals original, 200 of 200 "
                   "(100 UUID mode, 100 FPE mode)",
                   round_trips == 200, f"{round_trips} of 200"))
    fpe = report["fpe_fixtures"]
    checks.append(("FPE fixtures round-trip 12 of 12",
                   fpe["round_trip_ok"] == 12, f"{fpe['round_trip_ok']} of 12"))
    checks.append(("FPE fixtures format preserved 12 of 12",
                   fpe["format_ok"] == 12, f"{fpe['format_ok']} of 12"))
    checks.append(("NIST FF3 test vector matches",
                   report["nist_vector"]["match"], ""))
    checks.append(("vault deterministic",
                   report["vault"]["deterministic"], ""))
    checks.append(("vault lookup round-trip",
                   report["vault"]["lookup_round_trip"], ""))
    checks.append(("audit log verifies",
                   report["audit"]["verify_ok"], ""))
    checks.append(("tampered audit log detected",
                   report["audit"]["tamper_detected"],
                   f"bad seq {report['audit']['tamper_bad_seq']}"))
    pre_p50 = max(report["dev_rules_only"]["pre_latency_ms"]["p50"],
                  report["holdout_rules_only"]["pre_latency_ms"]["p50"])
    checks.append(("rules-only pre-flight p50 < 5 ms",
                   pre_p50 < 5.0, f"p50 {pre_p50} ms"))
    post_p50 = max(report["dev_rules_only"]["post_latency_ms"]["p50"],
                   report["holdout_rules_only"]["post_latency_ms"]["p50"])
    checks.append(("post-flight unmask p50 < 5 ms",
                   post_p50 < 5.0, f"p50 {post_p50} ms"))
    if report["model_leg"]["measured"]:
        combined = report["model_leg"]["combined"]["metrics"]["OVERALL"]
        checks.append(("rules-plus-model recall >= 0.90",
                       combined["recall"] >= 0.90,
                       f"recall {combined['recall']}"))
        checks.append(("rules-plus-model precision >= 0.90",
                       combined["precision"] >= 0.90,
                       f"precision {combined['precision']}"))
        leaks_m = report["model_leg"]["combined"]["residual_leaks"]
        checks.append(("rules-plus-model residual leaks 0",
                       leaks_m == 0, f"leaks {leaks_m}"))
    return checks


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", action="store_true",
                        help="run the gemma3:4b model leg")
    parser.add_argument("--live-dispatcher", action="store_true",
                        help="attempt one real dispatcher call")
    args = parser.parse_args()

    workdir = tempfile.mkdtemp(prefix="pii-proxy-demo-")
    lines = []
    lines.append("Deterministic PII unmasking proxy - live demo evidence")
    lines.append("DGX Spark, Ollama, dispatcher :18791")
    lines.append("All PII values below are invented.")
    lines.append("")
    failures = []

    print("Running frozen eval (rules-only)...")
    report = run_eval(workdir=workdir, use_model=args.model)
    lines.append("Frozen eval (EVAL.md):")
    for split in ("dev_rules_only", "holdout_rules_only"):
        summary = report[split]
        overall = summary["metrics"]["OVERALL"]
        lines.append(
            f"  {split}: {summary['cases']} cases, "
            f"{summary['gold_spans']} gold spans, recall "
            f"{overall['recall']}, precision {overall['precision']} "
            f"(tp={overall['tp']} fp={overall['fp']} "
            f"fn={overall['fn']}), residual leaks "
            f"{summary['residual_leaks']}, round-trip "
            f"{summary['round_trip_ok']}/{summary['cases']}, "
            f"pre-flight p50 "
            f"{summary['pre_latency_ms']['p50']} ms, post-flight p50 "
            f"{summary['post_latency_ms']['p50']} ms")
    for mode in ("dev", "holdout"):
        summary = report["fpe_mode"][mode]
        overall = summary["metrics"]["OVERALL"]
        lines.append(
            f"  fpe mode {mode}: recall {overall['recall']}, precision "
            f"{overall['precision']}, residual leaks "
            f"{summary['residual_leaks']}, round-trip "
            f"{summary['round_trip_ok']}/{summary['cases']}")
    if report["model_leg"]["measured"]:
        combined = report["model_leg"]["combined"]
        overall = combined["metrics"]["OVERALL"]
        lat = report["model_leg"]["model_latency_ms"]
        lines.append(
            f"  rules plus model ({report['model_leg']['model']}): "
            f"residual cases {report['model_leg']['residual_cases']}, "
            f"model errors {report['model_leg']['model_errors']}, "
            f"recall {overall['recall']}, precision "
            f"{overall['precision']} (tp={overall['tp']} "
            f"fp={overall['fp']} fn={overall['fn']}), residual leaks "
            f"{combined['residual_leaks']}, model latency mean "
            f"{lat['mean']} ms, p50 {lat['p50']} ms, "
            f"max {lat['max']} ms")
    else:
        lines.append("  model leg: not measured "
                     "(--model not passed, or every call errored)")
    lines.append(
        f"  FPE fixtures: round-trip "
        f"{report['fpe_fixtures']['round_trip_ok']}/"
        f"{report['fpe_fixtures']['checked']}, format "
        f"{report['fpe_fixtures']['format_ok']}/"
        f"{report['fpe_fixtures']['checked']}")
    lines.append(
        f"  NIST FF3 vector: match={report['nist_vector']['match']}, "
        f"round-trip={report['nist_vector']['round_trip_ok']}")
    lines.append(
        f"  vault: tokens stored {report['vault']['tokens_stored']}, "
        f"deterministic={report['vault']['deterministic']}, "
        f"lookup round-trip={report['vault']['lookup_round_trip']}")
    lines.append(
        f"  audit: entries {report['audit']['entries']}, "
        f"verify={report['audit']['verify_ok']}, tamper detected="
        f"{report['audit']['tamper_detected']} "
        f"(bad seq {report['audit']['tamper_bad_seq']})")
    lines.append("")

    print("Worked example: redact, then unmask.")
    vault = TokenVault(os.path.join(workdir, "demo-vault.db"))
    audit = AuditLog(os.path.join(workdir, "demo-audit.jsonl"))
    fpe = FormatPreserving.load_or_create(
        os.path.join(workdir, "demo-fpe.key"))
    pre = PreFlightProxy(vault, audit, fpe=fpe,
                         fpe_entities=frozenset({"CARD_NO", "SSN"}))
    post = PostFlightProxy(vault, audit, fpe=fpe)
    red = pre.redact(SAMPLE)
    unmasked = post.unmask(red.redacted)
    lines.append("Worked example (FPE mode for card and SSN):")
    lines.append(f"  original:  {SAMPLE}")
    lines.append(f"  redacted:  {red.redacted}")
    lines.append(f"  unmasked:  {unmasked.restored}")
    lines.append(f"  round-trip identical: {unmasked.restored == SAMPLE}")
    lines.append(f"  tokens: {len(red.tokens)}, "
                 f"pre-flight {red.latency_ms:.3f} ms, "
                 f"post-flight {unmasked.latency_ms:.3f} ms")
    lines.append("")

    print("Mock dispatcher wrap: redact, dispatch, unmask.")
    server = make_mock_server()
    try:
        port = server.server_address[1]
        client = DispatcherClient(
            pre, post, base_url=f"http://127.0.0.1:{port}", timeout=30)
        result = client.call(SAMPLE)
        lines.append("Mock dispatcher wrap:")
        lines.append(f"  redacted sent: {result['redacted']}")
        lines.append(f"  raw reply:     {result['reply']}")
        lines.append(f"  restored:      {result['restored_reply']}")
        lines.append(f"  restored count: {result['restored_count']}")
        lines.append(f"  pre-flight {result['pre_flight_latency_ms']} ms, "
                     f"post-flight {result['post_flight_latency_ms']} ms")
        if result["restored_reply"] != "You said: " + SAMPLE:
            failures.append("mock dispatcher wrap did not restore exactly")
    finally:
        server.shutdown()
        server.server_close()
    lines.append("")

    if args.live_dispatcher:
        print("Live dispatcher probe (one call, best effort)...")
        live = DispatcherClient(pre, post, timeout=180)
        try:
            result = live.call(LIVE_PROMPT)
            lines.append("Live dispatcher probe (:18791):")
            lines.append(f"  redacted sent: {result['redacted']}")
            lines.append(f"  route: {result['route']}, "
                         f"reason: {result['reason']}")
            lines.append(f"  raw reply: {result['reply'][:200]}")
            lines.append(f"  restored reply: "
                         f"{result['restored_reply'][:200]}")
            lines.append(f"  restored count: {result['restored_count']}")
            if "Aarav Sharma" in result["reply"]:
                failures.append(
                    "live dispatcher reply contained raw PII")
        except DispatcherError as exc:
            lines.append("Live dispatcher probe (:18791): FAILED")
            lines.append(f"  error: {exc}")
            lines.append("  (best-effort probe only; the mock wrap above "
                         "is the gated check)")
        lines.append("")

    print("Threshold checks (EVAL.md)...")
    checks = check_thresholds(report)
    lines.append("Threshold checks (EVAL.md):")
    for name, passed, detail in checks:
        lines.append(f"  {'PASS' if passed else 'FAIL'}: {name}"
                     + (f" ({detail})" if detail else ""))
        if not passed:
            failures.append(name)
    lines.append("")

    ok, bad_seq, count = audit.verify()
    lines.append(f"Demo audit log: {count} entries, verify={ok}")
    lines.append("")

    evidence_path = os.path.join(ROOT, "demo", "evidence.txt")
    with open(evidence_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    shutil.copyfile(os.path.join(workdir, "audit.jsonl"),
                    os.path.join(ROOT, "demo", "audit.jsonl"))
    vault.close()
    shutil.rmtree(workdir, ignore_errors=True)
    print(f"Evidence written to {evidence_path}")
    for name, passed, detail in checks:
        print(f"  {'PASS' if passed else 'FAIL'}: {name}")
    if failures:
        print("DEMO FAILED: " + "; ".join(failures))
        return 1
    print("DEMO PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

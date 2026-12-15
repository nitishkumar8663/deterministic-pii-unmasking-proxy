"""Probe: show gemma3:4b raw replies on the bare-name leak cases.

Diagnostic only, not part of the eval. Prints the raw model reply
and the parsed spans for each case where the rules layer missed
gold, so a prompt or parsing fix can be judged from evidence.
"""
import json
import os
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from pii_proxy.dataset import build_dataset  # noqa: E402
from pii_proxy.model_leg import (  # noqa: E402
    DEFAULT_BASE_URL, DEFAULT_MODEL, _model_prompt, parse_model_spans)
from pii_proxy.patterns import find_spans  # noqa: E402

CASES = [12, 14, 17, 20, 26, 30]  # dev indices with bare-name misses


def main():
    data = build_dataset()
    dev = [c for c in data if c["split"] == "dev"]
    hold = [c for c in data if c["split"] == "holdout"]
    targets = [dev[i - 1] for i in CASES]
    targets += [hold[2], hold[8]]  # H3, H9
    for case in targets:
        text = case["text"]
        gold = [text[s:e] for s, e, _t in case["gold"]]
        rules = find_spans(text)
        missed = [g for g in gold
                  if not any(text[s.start:s.end] == g for s in rules)]
        payload = {
            "model": DEFAULT_MODEL, "prompt": _model_prompt(text),
            "stream": False, "options": {"temperature": 0.0},
        }
        req = urllib.request.Request(
            DEFAULT_BASE_URL + "/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            raw = body.get("response", "").strip()
            latency = (time.perf_counter() - started) * 1000.0
        except Exception as exc:  # noqa: BLE001 - probe prints errors
            print(f"TEXT: {text}")
            print(f"  missed gold: {missed}")
            print(f"  ERROR: {exc}")
            print()
            continue
        spans = parse_model_spans(text, raw)
        print(f"TEXT: {text}")
        print(f"  missed gold: {missed}")
        print(f"  latency: {latency:.0f} ms")
        print(f"  raw reply: {raw[:400]!r}")
        print(f"  parsed: {[(s.start, s.end, s.entity) for s in spans]}")
        print()


if __name__ == "__main__":
    main()

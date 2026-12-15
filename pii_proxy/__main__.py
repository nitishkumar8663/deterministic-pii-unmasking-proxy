"""CLI for the PII unmasking proxy.

Usage:
  python3 -m pii_proxy eval [--model] [--model-name NAME]
      [--workdir DIR] [--out FILE]
      Run the frozen eval (EVAL.md) and print the JSON report.
      --model also runs the gemma3:4b leg on the residual subset;
      without it, only the rules leg is measured.
  python3 -m pii_proxy verify-log PATH
      Verify the hash chain of an audit log file.
"""
from __future__ import annotations

import argparse
import json
import sys

from .audit import AuditLog
from .eval import run_eval
from .model_leg import DEFAULT_BASE_URL, DEFAULT_MODEL


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pii_proxy")
    sub = parser.add_subparsers(dest="command", required=True)

    eval_parser = sub.add_parser("eval", help="run the frozen eval")
    eval_parser.add_argument("--model", action="store_true",
                             help="also run the model leg")
    eval_parser.add_argument("--model-name", default=DEFAULT_MODEL)
    eval_parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    eval_parser.add_argument("--timeout", type=int, default=120)
    eval_parser.add_argument("--workdir", default=None)
    eval_parser.add_argument("--out", default=None)

    verify_parser = sub.add_parser(
        "verify-log", help="verify an audit log hash chain")
    verify_parser.add_argument("path")

    args = parser.parse_args(argv)
    if args.command == "eval":
        report = run_eval(
            workdir=args.workdir, use_model=args.model,
            model=args.model_name, base_url=args.base_url,
            timeout=args.timeout)
        text = json.dumps(report, indent=2, sort_keys=True)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(text + "\n")
        print(text)
        return 0
    if args.command == "verify-log":
        ok, bad_seq, count = AuditLog.verify_file(args.path)
        print(json.dumps({"ok": ok, "bad_seq": bad_seq,
                          "entries": count}))
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())

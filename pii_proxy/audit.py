"""Append-only audit log with a SHA-256 hash chain.

New in this project. Every pre-flight redaction and every
post-flight unmasking appends one entry. Each entry carries the
hash of the previous entry, so any alteration, deletion or
reordering breaks the chain and is detected by verify().

No PII value ever enters the log. Entries record token ids (UUIDs
or FPE ciphertexts), entity types, counts and latencies only. The
log is the tamper-evidence for the proxy: a reviewer can confirm
that every outbound payload was redacted and every inbound reply
was unmasked, and that the record itself was not edited after the
fact.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64


def _canonical(entry):
    return json.dumps(entry, sort_keys=True, separators=(",", ":"))


def _entry_hash(prev_hash, entry):
    return hashlib.sha256(
        (prev_hash + _canonical(entry)).encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only JSONL log with a hash chain."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._last_hash, self._last_seq = self._scan_tail()

    def _scan_tail(self):
        last_hash = GENESIS_HASH
        last_seq = 0
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    last_hash = entry["hash"]
                    last_seq = entry["seq"]
        return last_hash, last_seq

    def append(self, direction, event, token_ids, counts=None,
               latency_ms=None):
        """Append one entry. Returns its sequence number."""
        seq = self._last_seq + 1
        entry = {
            "seq": seq,
            "ts": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "direction": direction,
            "event": event,
            "token_ids": sorted(set(token_ids)),
            "counts": counts or {},
        }
        if latency_ms is not None:
            entry["latency_ms"] = round(latency_ms, 3)
        entry["prev_hash"] = self._last_hash
        entry["hash"] = _entry_hash(self._last_hash, entry)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        self._last_hash = entry["hash"]
        self._last_seq = seq
        return seq

    def verify(self):
        """Verify the whole chain.

        Returns (ok, bad_seq, count): ok True when every hash links
        and every sequence number is consecutive from 1; otherwise
        bad_seq is the first sequence number that fails.
        """
        prev_hash = GENESIS_HASH
        expected_seq = 1
        count = 0
        if not os.path.exists(self.path):
            return True, None, 0
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                count += 1
                if entry.get("seq") != expected_seq:
                    return False, expected_seq, count
                stored = entry.get("hash")
                check = dict(entry)
                check.pop("hash", None)
                # The hash covers prev_hash plus the entry fields,
                # including prev_hash itself, exactly as append() built it.
                recomputed = _entry_hash(
                    entry.get("prev_hash", ""), check)
                if (entry.get("prev_hash") != prev_hash
                        or stored != recomputed):
                    return False, entry.get("seq"), count
                prev_hash = stored
                expected_seq += 1
        return True, None, count

    @staticmethod
    def verify_file(path):
        """Verify a log file without opening it for append."""
        log = AuditLog.__new__(AuditLog)
        log.path = os.path.abspath(path)
        return log.verify()

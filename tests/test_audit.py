"""Tests for the hash-chained audit log."""
import json
import os
import tempfile
import unittest

from pii_proxy.audit import AuditLog


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "audit.jsonl")
        self.log = AuditLog(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_append_and_verify(self):
        self.log.append("pre-flight", "redact", ["token-a"],
                        counts={"spans": 1})
        self.log.append("post-flight", "unmask", [],
                        counts={"restored": 1})
        ok, bad_seq, count = self.log.verify()
        self.assertTrue(ok)
        self.assertIsNone(bad_seq)
        self.assertEqual(count, 2)

    def test_sequence_numbers_consecutive(self):
        seqs = [self.log.append("pre-flight", "redact", [f"t{i}"])
                for i in range(3)]
        self.assertEqual(seqs, [1, 2, 3])

    def test_tampered_entry_detected(self):
        for i in range(3):
            self.log.append("pre-flight", "redact", [f"t{i}"])
        with open(self.path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        entry = json.loads(lines[1])
        entry["counts"] = {"spans": 999}
        lines[1] = json.dumps(entry, sort_keys=True) + "\n"
        with open(self.path, "w", encoding="utf-8") as f:
            f.writelines(lines)
        ok, bad_seq, _count = AuditLog.verify_file(self.path)
        self.assertFalse(ok)
        self.assertEqual(bad_seq, 2)

    def test_deleted_entry_detected(self):
        for i in range(3):
            self.log.append("pre-flight", "redact", [f"t{i}"])
        with open(self.path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        del lines[1]
        with open(self.path, "w", encoding="utf-8") as f:
            f.writelines(lines)
        ok, bad_seq, _count = AuditLog.verify_file(self.path)
        self.assertFalse(ok)
        self.assertEqual(bad_seq, 2)

    def test_reordered_entries_detected(self):
        for i in range(3):
            self.log.append("pre-flight", "redact", [f"t{i}"])
        with open(self.path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        lines[0], lines[1] = lines[1], lines[0]
        with open(self.path, "w", encoding="utf-8") as f:
            f.writelines(lines)
        ok, _bad_seq, _count = AuditLog.verify_file(self.path)
        self.assertFalse(ok)

    def test_empty_log_verifies(self):
        ok, bad_seq, count = AuditLog.verify_file(self.path)
        self.assertTrue(ok)
        self.assertIsNone(bad_seq)
        self.assertEqual(count, 0)

    def test_no_values_in_log(self):
        self.log.append("pre-flight", "redact",
                        ["550e8400-e29b-41d4-a716-446655440000"],
                        counts={"spans": 1})
        with open(self.path, "r", encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn("aarav.sharma", raw)
        self.assertNotIn("4111111111111111", raw)


if __name__ == "__main__":
    unittest.main()

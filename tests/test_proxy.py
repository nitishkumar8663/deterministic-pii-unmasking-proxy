"""Tests for the pre-flight and post-flight proxies."""
import os
import re
import tempfile
import unittest

from pii_proxy.audit import AuditLog
from pii_proxy.fpe import FormatPreserving, NIST_KEY, NIST_TWEAK
from pii_proxy.proxy import PostFlightProxy, PreFlightProxy
from pii_proxy.vault import TokenVault

UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class ProxyTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = TokenVault(os.path.join(self.tmp.name, "vault.db"))
        self.audit = AuditLog(os.path.join(self.tmp.name, "audit.jsonl"))
        self.fpe = FormatPreserving(NIST_KEY, NIST_TWEAK)
        self.pre = PreFlightProxy(self.vault, self.audit)
        self.post = PostFlightProxy(self.vault, self.audit)

    def tearDown(self):
        self.vault.close()
        self.tmp.cleanup()


class TestPreFlight(ProxyTestCase):
    def test_redact_removes_values(self):
        text = "Hi, my name is Aarav Sharma and my email is a@b.com."
        red = self.pre.redact(text)
        self.assertNotIn("Aarav Sharma", red.redacted)
        self.assertNotIn("a@b.com", red.redacted)
        self.assertEqual(len(UUID_RE.findall(red.redacted)), 2)

    def test_redact_replaces_ssn_and_card_with_uuids(self):
        text = "SSN 123-45-6789 and card 4111 1111 1111 1111."
        red = self.pre.redact(text)
        self.assertNotIn("123-45-6789", red.redacted)
        self.assertNotIn("4111 1111 1111 1111", red.redacted)
        self.assertEqual(len(UUID_RE.findall(red.redacted)), 2)

    def test_same_value_same_token_across_texts(self):
        first = self.pre.redact("Email a@example.com here.")
        second = self.pre.redact("Again a@example.com there.")
        self.assertEqual(UUID_RE.findall(first.redacted),
                         UUID_RE.findall(second.redacted))

    def test_secret_redacted_with_uuid(self):
        text = "My key is AKIAIOSFODNN7EXAMPLE, do not share."
        red = self.pre.redact(text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", red.redacted)
        self.assertEqual(len(UUID_RE.findall(red.redacted)), 1)

    def test_no_pii_text_unchanged(self):
        text = "The weather in London is fine today."
        red = self.pre.redact(text)
        self.assertEqual(red.redacted, text)
        self.assertEqual(red.tokens, [])

    def test_empty_text(self):
        red = self.pre.redact("")
        self.assertEqual(red.redacted, "")
        self.assertEqual(red.tokens, [])

    def test_latency_recorded(self):
        red = self.pre.redact("Hi, my name is Aarav Sharma.")
        self.assertGreaterEqual(red.latency_ms, 0.0)

    def test_audit_entries_written(self):
        self.pre.redact("Hi, my name is Aarav Sharma.")
        self.post.unmask("nothing here")
        ok, _bad, count = self.audit.verify()
        self.assertTrue(ok)
        self.assertEqual(count, 2)


class TestRoundTrip(ProxyTestCase):
    def test_unmask_restores_exactly(self):
        text = ("Contact Priya Nair at priya.nair@example.org or "
                "07700 900789, card 4111 1111 1111 1111.")
        red = self.pre.redact(text)
        restored = self.post.unmask(red.redacted)
        self.assertEqual(restored.restored, text)
        # 3 tokens, not 4: the bare name "Priya Nair" has no intro
        # word, so the rules layer leaves it for the model leg.
        self.assertEqual(restored.restored_count, 3)

    def test_unmask_leaves_unknown_uuids_alone(self):
        text = "Token 550e8400-e29b-41d4-a716-446655440000 unknown."
        restored = self.post.unmask(text)
        self.assertEqual(restored.restored, text)
        self.assertEqual(restored.restored_count, 0)


class TestFpeMode(ProxyTestCase):
    def setUp(self):
        super().setUp()
        self.pre_fpe = PreFlightProxy(
            self.vault, self.audit, fpe=self.fpe,
            fpe_entities=frozenset({"CARD_NO", "SSN"}))
        self.post_fpe = PostFlightProxy(self.vault, self.audit,
                                        fpe=self.fpe)

    def test_fpe_card_keeps_format(self):
        text = "My card number is 4111 1111 1111 1111."
        red = self.pre_fpe.redact(text)
        self.assertNotIn("4111 1111 1111 1111", red.redacted)
        match = re.search(r"\d{4} \d{4} \d{4} \d{4}", red.redacted)
        self.assertIsNotNone(match)
        self.assertNotIn("4111", red.redacted)
        restored = self.post_fpe.unmask(red.redacted)
        self.assertEqual(restored.restored, text)

    def test_fpe_ssn_keeps_format(self):
        text = "My SSN is 123-45-6789."
        red = self.pre_fpe.redact(text)
        match = re.search(r"\d{3}-\d{2}-\d{4}", red.redacted)
        self.assertIsNotNone(match)
        self.assertNotIn("123-45-6789", red.redacted)
        restored = self.post_fpe.unmask(red.redacted)
        self.assertEqual(restored.restored, text)

    def test_fpe_mode_leaves_other_entities_as_uuids(self):
        text = "Email a@example.com, card 4111 1111 1111 1111."
        red = self.pre_fpe.redact(text)
        self.assertEqual(len(UUID_RE.findall(red.redacted)), 1)
        self.assertIsNotNone(
            re.search(r"\d{4} \d{4} \d{4} \d{4}", red.redacted))


if __name__ == "__main__":
    unittest.main()

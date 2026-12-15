"""Tests for the token vault."""
import os
import tempfile
import unittest

from pii_proxy.vault import TokenVault, token_for


class TestVault(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "vault.db")
        self.vault = TokenVault(self.path)

    def tearDown(self):
        self.vault.close()
        self.tmp.cleanup()

    def test_deterministic_token(self):
        first = self.vault.tokenize("EMAIL", "a@example.com")
        second = self.vault.tokenize("EMAIL", "a@example.com")
        self.assertEqual(first, second)
        self.assertEqual(first, token_for("EMAIL", "a@example.com"))

    def test_distinct_values_distinct_tokens(self):
        one = self.vault.tokenize("EMAIL", "a@example.com")
        two = self.vault.tokenize("EMAIL", "b@example.com")
        self.assertNotEqual(one, two)

    def test_same_entity_matters(self):
        # Same digits as a card and as an account number are different
        # values in different entity types, so different tokens.
        card = self.vault.tokenize("CARD_NO", "4111111111111111")
        account = self.vault.tokenize("ACCOUNT_NO", "4111111111111111")
        self.assertNotEqual(card, account)

    def test_formatting_variants_share_a_token(self):
        spaced = self.vault.tokenize("CARD_NO", "4111 1111 1111 1111")
        plain = self.vault.tokenize("CARD_NO", "4111111111111111")
        self.assertEqual(spaced, plain)

    def test_lookup_round_trip(self):
        token = self.vault.tokenize("SSN", "123-45-6789")
        self.assertEqual(self.vault.lookup(token), "123-45-6789")

    def test_lookup_unknown_is_none(self):
        self.assertIsNone(
            self.vault.lookup("00000000-0000-0000-0000-000000000000"))

    def test_persists_across_reopen(self):
        token = self.vault.tokenize("EMAIL", "a@example.com")
        self.vault.close()
        reopened = TokenVault(self.path)
        try:
            self.assertEqual(reopened.lookup(token), "a@example.com")
            self.assertEqual(reopened.tokenize("EMAIL", "a@example.com"),
                             token)
        finally:
            reopened.close()
        self.vault = TokenVault(self.path)

    def test_no_plaintext_in_db_file(self):
        self.vault.tokenize("CARD_NO", "4111111111111111")
        self.vault.tokenize("EMAIL", "aarav.sharma@example.com")
        self.vault.close()
        with open(self.path, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"4111111111111111", raw)
        self.assertNotIn(b"aarav.sharma", raw)
        self.vault = TokenVault(self.path)

    def test_fpe_mapping_round_trip(self):
        self.vault.tokenize_fpe("CARD_NO", "2862744565289534",
                                "4111111111111111")
        self.assertEqual(self.vault.lookup("2862744565289534"),
                         "4111111111111111")
        self.assertIn("2862744565289534", self.vault.fpe_tokens())

    def test_key_file_is_private(self):
        mode = os.stat(self.path + ".key").st_mode & 0o777
        self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()

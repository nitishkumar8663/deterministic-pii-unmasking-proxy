"""Tests for the FF3 format-preserving encryption leg."""
import os
import tempfile
import unittest

from pii_proxy.fpe import (
    NIST_CIPHERTEXT,
    NIST_KEY,
    NIST_PLAINTEXT,
    NIST_TWEAK,
    FormatPreserving,
)


class TestFPE(unittest.TestCase):
    def setUp(self):
        self.fpe = FormatPreserving(NIST_KEY, NIST_TWEAK)

    def test_nist_vector(self):
        self.assertEqual(self.fpe.encrypt_digits(NIST_PLAINTEXT),
                         NIST_CIPHERTEXT)
        self.assertEqual(self.fpe.decrypt_digits(NIST_CIPHERTEXT),
                         NIST_PLAINTEXT)

    def test_card_round_trip_and_format(self):
        for card in ("4111111111111111", "5500000000000004",
                     "378282246310005", "4242424242424242"):
            encrypted = self.fpe.encrypt_digits(card)
            self.assertEqual(len(encrypted), len(card))
            self.assertTrue(encrypted.isdigit())
            self.assertNotEqual(encrypted, card)
            self.assertEqual(self.fpe.decrypt_digits(encrypted), card)

    def test_separators_preserved(self):
        spaced = "4111 1111 1111 1111"
        encrypted = self.fpe.encrypt_digits(spaced)
        self.assertEqual(encrypted[4], " ")
        self.assertEqual(encrypted[9], " ")
        self.assertEqual(encrypted[14], " ")
        self.assertEqual(self.fpe.decrypt_digits(encrypted), spaced)
        ssn = "123-45-6789"
        encrypted_ssn = self.fpe.encrypt_digits(ssn)
        self.assertEqual(encrypted_ssn[3], "-")
        self.assertEqual(encrypted_ssn[6], "-")
        self.assertEqual(self.fpe.decrypt_digits(encrypted_ssn), ssn)

    def test_different_tweak_differs(self):
        other = FormatPreserving(NIST_KEY, "0000000000000000")
        self.assertNotEqual(other.encrypt_digits(NIST_PLAINTEXT),
                            NIST_CIPHERTEXT)

    def test_wrong_key_does_not_recover(self):
        encrypted = self.fpe.encrypt_digits("4111111111111111")
        wrong = FormatPreserving("00112233445566778899AABBCCDDEEFF",
                                 NIST_TWEAK)
        self.assertNotEqual(wrong.decrypt_digits(encrypted),
                            "4111111111111111")

    def test_too_short_rejected(self):
        with self.assertRaises(ValueError):
            self.fpe.encrypt_digits("1234")

    def test_key_persists_in_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "fpe.key")
            first = FormatPreserving.load_or_create(key_path)
            second = FormatPreserving.load_or_create(key_path)
            self.assertEqual(first.key_hex, second.key_hex)
            self.assertEqual(
                first.encrypt_digits("4111111111111111"),
                second.encrypt_digits("4111111111111111"))
            mode = os.stat(key_path).st_mode & 0o777
            self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()

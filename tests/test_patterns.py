"""Tests for the deterministic PII patterns (P01-P13)."""
import unittest

from pii_proxy.patterns import Span, find_spans, list_patterns


def spans_by_type(text):
    return {s.entity for s in find_spans(text)}


class TestPatterns(unittest.TestCase):
    def test_ssn_dashed(self):
        spans = find_spans("My SSN is 123-45-6789.")
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].entity, "SSN")
        self.assertEqual(spans[0].pattern_id, "P13")

    def test_ssn_spaced(self):
        spans = find_spans("SSN 123 45 6789 on file.")
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].entity, "SSN")

    def test_card_luhn_gate(self):
        # Fails Luhn: must not match as a card.
        self.assertEqual(find_spans("Card 4111 1111 1111 1112."), [])
        spans = find_spans("Card 4111 1111 1111 1111.")
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].entity, "CARD_NO")

    def test_nine_digit_run_without_passport_word(self):
        self.assertEqual(
            find_spans("Order number 123456789 arrived today."), [])

    def test_plain_date_without_birth_word(self):
        self.assertEqual(
            find_spans("The meeting is on 30/08/1994, bring slides."), [])

    def test_dob_with_birth_word(self):
        spans = find_spans("I was born on 30/08/1994.")
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].entity, "DOB")

    def test_email_phone_postcode(self):
        text = "Reach me at a@example.com or 07700 900123, SW1A 1AA."
        types = spans_by_type(text)
        self.assertEqual(types, {"EMAIL", "PHONE_UK", "POSTCODE_UK"})

    def test_account_needs_context_word(self):
        self.assertEqual(find_spans("Reference 12345678 closed."), [])
        spans = find_spans("The account 12345678 is closed.")
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].entity, "ACCOUNT_NO")

    def test_overlap_longest_wins(self):
        # IBAN contains digit runs; only the IBAN span survives.
        spans = find_spans("IBAN GB29NWBK60161331926819 for transfer.")
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].entity, "IBAN")

    def test_pattern_table_lists_thirteen(self):
        self.assertEqual(len(list_patterns()), 13)
        self.assertEqual(list_patterns()[-1]["id"], "P13")

    def test_no_pii_text_is_empty(self):
        self.assertEqual(
            find_spans("The weather in London is fine today."), [])


if __name__ == "__main__":
    unittest.main()

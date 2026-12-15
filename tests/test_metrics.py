"""Tests for the metrics (recall, precision, residual leak)."""
import unittest

from pii_proxy.metrics import evaluate, residual_leak


class TestEvaluate(unittest.TestCase):
    def test_perfect_score(self):
        gold = [(0, 5, "EMAIL"), (10, 15, "PERSON")]
        result = evaluate(list(gold), gold)
        self.assertEqual(result["OVERALL"]["recall"], 1.0)
        self.assertEqual(result["OVERALL"]["precision"], 1.0)

    def test_partial_recall(self):
        gold = [(0, 5, "EMAIL"), (10, 15, "PERSON"), (20, 25, "SSN")]
        predicted = [(0, 5, "EMAIL")]
        result = evaluate(predicted, gold)
        self.assertEqual(result["OVERALL"]["tp"], 1)
        self.assertEqual(result["OVERALL"]["fn"], 2)
        self.assertEqual(result["OVERALL"]["recall"], 0.333)

    def test_wrong_type_is_not_a_hit(self):
        gold = [(0, 5, "EMAIL")]
        predicted = [(0, 5, "PERSON")]
        result = evaluate(predicted, gold)
        self.assertEqual(result["OVERALL"]["tp"], 0)
        self.assertEqual(result["OVERALL"]["fp"], 1)
        self.assertEqual(result["OVERALL"]["fn"], 1)

    def test_empty_sets_score_one(self):
        result = evaluate([], [])
        self.assertEqual(result["OVERALL"]["recall"], 1.0)
        self.assertEqual(result["OVERALL"]["precision"], 1.0)


class TestResidualLeak(unittest.TestCase):
    def test_clean_payload_has_no_leak(self):
        payload = "Contact [PERSON_1] at [EMAIL_1]."
        self.assertEqual(
            residual_leak(payload, ["Aarav Sharma", "a@example.com"]), [])

    def test_verbatim_leak_found(self):
        payload = "Contact Aarav Sharma at a@example.com."
        self.assertEqual(
            residual_leak(payload, ["Aarav Sharma", "a@example.com"]),
            ["Aarav Sharma", "a@example.com"])

    def test_reformatted_number_still_a_leak(self):
        payload = "Call 07700900123 any time."
        self.assertEqual(
            residual_leak(payload, ["07700 900123"]), ["07700 900123"])

    def test_dashed_number_still_a_leak(self):
        payload = "Card 4111-1111-1111-1111 declined."
        self.assertEqual(
            residual_leak(payload, ["4111 1111 1111 1111"]),
            ["4111 1111 1111 1111"])


if __name__ == "__main__":
    unittest.main()

"""Tests for the frozen datasets (dev plus holdout)."""
import unittest

from pii_proxy.dataset import build_dataset


class TestDataset(unittest.TestCase):
    def setUp(self):
        self.data = build_dataset()
        self.dev = [c for c in self.data if c["split"] == "dev"]
        self.holdout = [c for c in self.data if c["split"] == "holdout"]

    def test_dev_size(self):
        self.assertEqual(len(self.dev), 70)
        self.assertEqual(sum(len(c["gold"]) for c in self.dev), 84)

    def test_holdout_size(self):
        self.assertEqual(len(self.holdout), 30)
        self.assertEqual(sum(len(c["gold"]) for c in self.holdout), 42)

    def test_gold_spans_slice_to_values(self):
        for case in self.data:
            for start, end, entity in case["gold"]:
                value = case["text"][start:end]
                self.assertTrue(value, f"empty gold span in {case}")
                self.assertEqual(value, value.strip(),
                                 f"gold span has edge space in {case}")

    def test_holdout_negatives_have_no_gold(self):
        negatives = [c for c in self.holdout if not c["gold"]]
        self.assertEqual(len(negatives), 7)
        self.assertTrue(any("Order number" in c["text"] for c in negatives))
        self.assertTrue(any("meeting is on" in c["text"] for c in negatives))
        self.assertTrue(any("claim number" in c["text"] for c in negatives))
        self.assertTrue(any("delivery is due" in c["text"] for c in negatives))

    def test_holdout_has_ssn_cases(self):
        ssn_cases = [c for c in self.holdout
                     if any(e == "SSN" for _s, _e, e in c["gold"])]
        self.assertEqual(len(ssn_cases), 8)

    def test_dev_negatives_have_no_gold(self):
        negatives = [c for c in self.dev if not c["gold"]]
        self.assertEqual(len(negatives), 13)


if __name__ == "__main__":
    unittest.main()

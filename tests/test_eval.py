"""End-to-end tests for the frozen eval runner."""
import os
import tempfile
import unittest

from pii_proxy.eval import run_eval


class TestRunEval(unittest.TestCase):
    def test_rules_only_meets_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_eval(workdir=os.path.join(tmp, "eval"))
        dev = report["dev_rules_only"]["metrics"]["OVERALL"]
        hold = report["holdout_rules_only"]["metrics"]["OVERALL"]
        self.assertGreaterEqual(dev["recall"], 0.80)
        self.assertGreaterEqual(dev["precision"], 0.95)
        self.assertGreaterEqual(hold["recall"], 0.80)
        self.assertGreaterEqual(hold["precision"], 0.90)
        self.assertEqual(
            report["dev_rules_only"]["residual_leaks"]
            + report["holdout_rules_only"]["residual_leaks"], 16)
        self.assertEqual(
            report["dev_rules_only"]["round_trip_ok"]
            + report["holdout_rules_only"]["round_trip_ok"]
            + report["fpe_mode"]["dev"]["round_trip_ok"]
            + report["fpe_mode"]["holdout"]["round_trip_ok"], 200)
        self.assertEqual(report["fpe_fixtures"]["round_trip_ok"], 12)
        self.assertEqual(report["fpe_fixtures"]["format_ok"], 12)
        self.assertTrue(report["nist_vector"]["match"])
        self.assertTrue(report["vault"]["deterministic"])
        self.assertTrue(report["vault"]["lookup_round_trip"])
        self.assertTrue(report["audit"]["verify_ok"])
        self.assertTrue(report["audit"]["tamper_detected"])

    def test_model_leg_unreachable_reports_not_measured(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_eval(
                workdir=os.path.join(tmp, "eval"), use_model=True,
                base_url="http://127.0.0.1:1", timeout=5)
        self.assertFalse(report["model_leg"]["measured"])
        self.assertIsNone(report["model_leg"]["combined"])
        self.assertGreater(report["model_leg"]["model_errors"], 0)


if __name__ == "__main__":
    unittest.main()

"""Offline acceptance checks for AbuseIPDB score and refresh policy."""

from datetime import datetime, timedelta
import unittest


class ReputationPolicyTests(unittest.TestCase):
    def test_score_threshold(self):
        from threat_guard.check_reputation import is_confirmed

        for score, expected in ((0, False), (79, False), (80, True), (100, True)):
            with self.subTest(score=score):
                self.assertEqual(is_confirmed(score), expected)

    def test_never_checked_is_due(self):
        from threat_guard.check_reputation import is_due

        self.assertTrue(is_due(None, datetime(2030, 1, 8, 12)))

    def test_refresh_at_seven_days_after_successful_check(self):
        from threat_guard.check_reputation import is_due

        checked_at = datetime(2030, 1, 1, 12)
        for age, expected in ((timedelta(0), False),
                              (timedelta(days=7, microseconds=-1), False),
                              (timedelta(days=7), True),
                              (timedelta(days=8), True)):
            with self.subTest(age=age):
                self.assertEqual(is_due(checked_at, checked_at + age), expected)


if __name__ == "__main__":
    unittest.main()

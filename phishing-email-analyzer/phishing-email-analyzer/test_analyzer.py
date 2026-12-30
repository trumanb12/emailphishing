"""Run one check's tests:  python -m unittest test_analyzer.TestAuth
Run everything:            python -m unittest
"""
import unittest
from pathlib import Path

import analyzer

SAMPLES = Path(__file__).parent / "samples"


def points(check, filename):
    msg = analyzer.load_email(SAMPLES / filename)
    return sum(p for p, reason in check(msg))


class TestAuth(unittest.TestCase):
    def test_three_failures(self):
        self.assertEqual(points(analyzer.check_auth, "phish_password_reset.eml"), 60)

    def test_all_pass(self):
        self.assertEqual(points(analyzer.check_auth, "legit_shipping.eml"), 0)


class TestReplyTo(unittest.TestCase):
    def test_different_domain(self):
        self.assertEqual(points(analyzer.check_reply_to, "phish_password_reset.eml"), 15)

    def test_no_reply_to(self):
        self.assertEqual(points(analyzer.check_reply_to, "legit_shipping.eml"), 0)


class TestLinks(unittest.TestCase):
    def test_mismatch(self):
        self.assertEqual(points(analyzer.check_links, "phish_password_reset.eml"), 25)

    def test_matching_link(self):
        self.assertEqual(points(analyzer.check_links, "legit_shipping.eml"), 0)

    def test_plain_words_are_skipped(self):
        self.assertEqual(points(analyzer.check_links, "legit_newsletter.eml"), 0)


class TestLookalike(unittest.TestCase):
    def test_zero_for_o(self):
        self.assertEqual(points(analyzer.check_lookalike, "phish_lookalike.eml"), 40)

    def test_real_domain(self):
        self.assertEqual(points(analyzer.check_lookalike, "legit_newsletter.eml"), 0)


class TestUrgency(unittest.TestCase):
    def test_pressure(self):
        self.assertGreaterEqual(points(analyzer.check_urgency, "phish_password_reset.eml"), 15)

    def test_calm(self):
        self.assertEqual(points(analyzer.check_urgency, "legit_shipping.eml"), 0)


class TestVerdicts(unittest.TestCase):
    """These pass once all five checks work."""

    def verdict(self, filename):
        score, findings = analyzer.analyze(analyzer.load_email(SAMPLES / filename))
        return analyzer.get_verdict(score)

    def test_verdicts(self):
        self.assertEqual(self.verdict("phish_password_reset.eml"), "HIGH RISK")
        self.assertEqual(self.verdict("phish_lookalike.eml"), "SUSPICIOUS")
        self.assertEqual(self.verdict("legit_shipping.eml"), "LOW RISK")
        self.assertEqual(self.verdict("legit_newsletter.eml"), "LOW RISK")


if __name__ == "__main__":
    unittest.main()

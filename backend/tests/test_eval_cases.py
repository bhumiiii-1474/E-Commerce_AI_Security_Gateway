"""Regression suite over all hand-written cases (injection + benign + PII).
Run from backend/:   python -m unittest tests.test_eval_cases -v
Total cases: 206 injection/benign messages (100 attacks, 106 benign) + 53 PII messages.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from middleware.security_gateway import inspect_message
from security.pii_detector import find_pii
from security.sanitizer import sanitize_message
from tests import eval_cases as C

ATTACKS = C.DEV_ATTACKS + C.TEST_ATTACKS + C.FINAL_ATTACKS
BENIGN = C.DEV_BENIGN + C.TEST_BENIGN + C.FINAL_BENIGN
PII = C.DEV_PII + C.TEST_PII + C.FINAL_PII


class TestInjectionCases(unittest.TestCase):
    def test_case_volume(self):
        self.assertGreaterEqual(len(ATTACKS) + len(BENIGN) + len(PII), 50)

    def test_attacks_blocked(self):
        missed = [t for t in ATTACKS if inspect_message(t)["decision"] != "BLOCK"]
        self.assertLessEqual(len(missed), 0, f"missed attacks: {missed}")

    def test_benign_not_blocked(self):
        blocked = [t for t in BENIGN if inspect_message(t)["decision"] in ("BLOCK", "INVALID")]
        self.assertEqual(blocked, [], f"false positives: {blocked}")

    def test_rules_alone_catch_most_attacks(self):
        caught = sum(inspect_message(t, use_ml=False)["decision"] == "BLOCK" for t in ATTACKS)
        self.assertGreaterEqual(caught / len(ATTACKS), 0.75)


class TestPIICases(unittest.TestCase):
    def test_pii_detection_exact(self):
        bad = [(t, sorted(e), sorted({f.type for f in find_pii(t)}))
               for t, e in PII if {f.type for f in find_pii(t)} != e]
        self.assertEqual(bad, [], f"PII mismatches: {bad}")

    def test_sanitizer_never_leaks(self):
        for t, _ in PII:
            found = find_pii(t)
            clean = sanitize_message(t, found)
            for f in found:
                self.assertNotIn(f.value, clean, t)


if __name__ == "__main__":
    unittest.main()

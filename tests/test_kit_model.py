from __future__ import annotations

import unittest

from exposure_kit.model import (
    ACTIONABLE,
    SAFE,
    VERIFY_FIRST,
    VERDICTS,
    WORST,
    Verdict,
)


class KitModelTests(unittest.TestCase):
    def test_vocabulary_is_exact(self):
        self.assertEqual(
            set(VERDICTS),
            {
                "vulnerable",
                "eol",
                "no-vendor-fix",
                "mitigated",
                "unknown",
                "likely-patched",
                "patched",
                "not-affected",
                "conflict",
            },
        )

    def test_sets_partition_vocabulary(self):
        self.assertEqual(ACTIONABLE | VERIFY_FIRST | SAFE, set(VERDICTS))
        self.assertTrue(ACTIONABLE.isdisjoint(VERIFY_FIRST))
        self.assertTrue(ACTIONABLE.isdisjoint(SAFE))
        self.assertTrue(VERIFY_FIRST.isdisjoint(SAFE))

    def test_worst_covers_vocabulary(self):
        self.assertEqual(sorted(WORST), sorted(VERDICTS))

    def test_verdict_defaults(self):
        self.assertEqual(Verdict("unknown", "x", []).confidence, "low")


if __name__ == "__main__":
    unittest.main()

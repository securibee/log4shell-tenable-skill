"""Extra judge tests for cases the research table does not generate.

These cover the edges the determination model names but the generated cases skip, so a
regression cannot quietly turn an exposed host into a safe one.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from exposure_kit.model import AssetEvidence, Install  # noqa: E402
from log4shell import rules  # noqa: E402


def judge(version, source_plugin="156000", findings=()):
    return rules.judge(Install(component="log4j", version=version, source_plugin=source_plugin),
                       {}, AssetEvidence(list(findings), {}, {}))


class EdgeTests(unittest.TestCase):
    def test_beta_build_is_vulnerable(self):
        self.assertEqual(judge("2.0-beta9").code, "vulnerable")

    def test_2_15_is_vulnerable_after_the_incomplete_fix(self):
        self.assertEqual(judge("2.15.0").code, "vulnerable")

    def test_1_x_is_end_of_life(self):
        self.assertEqual(judge("1.2.13").code, "eol")

    def test_empty_version_without_a_finding_is_unknown(self):
        self.assertEqual(judge("").code, "unknown")

    def test_finding_attributes_without_a_cve_list(self):
        v = judge("", findings=[{"plugin_id": "156002", "state": "ACTIVE"}])
        self.assertEqual((v.code, v.rule), ("vulnerable", "finding-only"))

    def test_fixed_finding_is_ignored(self):
        v = judge("2.17.1", findings=[{"plugin_id": "156327", "state": "FIXED"}])
        self.assertEqual(v.code, "patched")

    def test_patched_carries_positive_evidence(self):
        v = judge("2.17.1")
        self.assertTrue(v.evidence)
        self.assertNotEqual(v.evidence[0].type, "absence")

    def test_faq_override_changes_the_target(self):
        ev = AssetEvidence([], {}, {"fixed": {"2.17": "2.18.0"}})
        v = rules.judge(Install(component="log4j", version="2.17.1", source_plugin="156000"),
                        {}, ev)
        self.assertEqual((v.code, v.fix_target), ("vulnerable", "2.18.0"))


if __name__ == "__main__":
    unittest.main()

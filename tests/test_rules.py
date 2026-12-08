"""Log4Shell rules tests, generated from the research cases (section 8).

Each case is one test: judge() on the case's install, asset and evidence must return the
expected verdict code and rule. They fail with NotImplementedError until rules.py is
written. Add tests for parse_installs from real plugin output alongside these.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from exposure_kit.model import AssetEvidence, Install  # noqa: E402
from log4shell import rules  # noqa: E402


class RulesCaseTests(unittest.TestCase):
    def check(self, case):
        """case: a research builder:cases entry, as a dict or its JSON text."""
        if isinstance(case, str):
            case = json.loads(case)
        ev = case.get("evidence") or {}
        evidence = AssetEvidence(ev.get("cve_findings") or [], ev.get("context") or {},
                                 ev.get("faq") or {})
        verdict = rules.judge(Install(**case["install"]), dict(case.get("asset") or {}), evidence)
        self.assertEqual(verdict.code, case["expect"], case["name"])
        self.assertEqual(verdict.rule, case["rule"], case["name"])

    def test_case_log4j_2_14_1_is_vulnerable(self):
        self.check({'name': 'log4j 2.14.1 is vulnerable',
                    'install': {'component': 'log4j',
                                'version': '2.14.1',
                                'path': '/opt/app/lib/log4j-core-2.14.1.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host1.example.test',
                              'ips': [],
                              'fqdns': ['host1.example.test'],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [], 'context': {}, 'faq': {}},
                    'expect': 'vulnerable',
                    'rule': 'below-line-fixed'})

    def test_case_log4j_2_17_0_is_vulnerable(self):
        self.check({'name': 'log4j 2.17.0 is vulnerable',
                    'install': {'component': 'log4j',
                                'version': '2.17.0',
                                'path': '/opt/app/lib/log4j-core-2.17.0.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host2.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [], 'context': {}, 'faq': {}},
                    'expect': 'vulnerable',
                    'rule': 'below-line-fixed'})

    def test_case_log4j_1_2_is_end_of_life(self):
        self.check({'name': 'log4j 1.2 is end of life',
                    'install': {'component': 'log4j',
                                'version': '1.2.17',
                                'path': '/opt/app/lib/log4j-1.2.17.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host3.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [], 'context': {}, 'faq': {}},
                    'expect': 'eol',
                    'rule': 'eol-line'})

    def test_case_log4j_2_17_1_is_patched(self):
        self.check({'name': 'log4j 2.17.1 is patched',
                    'install': {'component': 'log4j',
                                'version': '2.17.1',
                                'path': '/opt/app/lib/log4j-core-2.17.1.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host4.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [], 'context': {}, 'faq': {}},
                    'expect': 'patched',
                    'rule': 'at-or-above-line-fixed'})

    def test_case_log4j_2_12_4_on_the_java_7_line_is_patched(self):
        self.check({'name': 'log4j 2.12.4 on the java 7 line is patched',
                    'install': {'component': 'log4j',
                                'version': '2.12.4',
                                'path': '/opt/app/lib/log4j-core-2.12.4.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host5.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [], 'context': {}, 'faq': {}},
                    'expect': 'patched',
                    'rule': 'at-or-above-line-fixed'})

    def test_case_log4j_2_3_2_on_the_java_6_line_is_patched(self):
        self.check({'name': 'log4j 2.3.2 on the java 6 line is patched',
                    'install': {'component': 'log4j',
                                'version': '2.3.2',
                                'path': '/opt/app/lib/log4j-core-2.3.2.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host6.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [], 'context': {}, 'faq': {}},
                    'expect': 'patched',
                    'rule': 'at-or-above-line-fixed'})

    def test_case_log4j_unknown_version_is_unverified(self):
        self.check({'name': 'log4j unknown version is unverified',
                    'install': {'component': 'log4j',
                                'version': 'unknown',
                                'path': '/opt/app/lib/bundle.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host7.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [], 'context': {}, 'faq': {}},
                    'expect': 'unknown',
                    'rule': 'no-version'})

    def test_case_log4j_fixed_version_with_an_active_cve_finding_conflicts(self):
        self.check({'name': 'log4j fixed version with an active cve finding conflicts',
                    'install': {'component': 'log4j',
                                'version': '2.17.1',
                                'path': '/opt/app/lib/log4j-core-2.17.1.jar',
                                'source_plugin': '156000'},
                    'asset': {'name': 'host8.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [{'plugin_id': '156327', 'state': 'ACTIVE'}],
                                 'context': {},
                                 'faq': {}},
                    'expect': 'conflict',
                    'rule': 'version-and-finding-disagree'})

    def test_case_log4j_with_no_version_and_an_active_cve_finding_is_vulnerable(self):
        self.check({'name': 'log4j with no version and an active cve finding is vulnerable',
                    'install': {'component': 'log4j', 'version': '', 'path': '', 'source_plugin': ''},
                    'asset': {'name': 'host9.example.test',
                              'ips': [],
                              'fqdns': [],
                              'os': 'Linux',
                              'sensors': ['VM']},
                    'evidence': {'cve_findings': [{'plugin_id': '156327', 'state': 'ACTIVE'}],
                                 'context': {},
                                 'faq': {}},
                    'expect': 'vulnerable',
                    'rule': 'finding-only'})


if __name__ == "__main__":
    unittest.main()

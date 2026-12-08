import contextlib
import copy
import io
import json
import re
import shutil
import tempfile
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from exposure_kit import assess, plan
from exposure_kit.advisories import Advisories, Distro
from exposure_kit.model import Evidence, Install, Verdict
from exposure_kit.owners import Owners
from tests import toy_rules

RUN = Path(__file__).parent / "fixtures" / "run"
ADVISORIES = Path(__file__).parent / "fixtures" / "advisories"
REAL_JUDGE = toy_rules.judge  # spies call this; toy_rules.judge is the mock while patched


def run_assess(run, rules=toy_rules):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        results, errors = assess.assess(run, rules)
    return {r.key: r for r in results}, errors, err.getvalue()


def codes(result):
    return [v.code for _, v in result.installs]


def det(asset_id, output, **kw):
    row = {"asset_id": asset_id, "asset": asset_id + ".example.test", "source": "VM",
           "plugin_id": "900001", "role": "detection", "output": output}
    row.update(kw)
    return row


class AssessFixtureTests(unittest.TestCase):
    def setUp(self):
        self.run = assess.load_run(RUN)
        self.by_key, self.errors, self.stderr = run_assess(self.run)

    def test_vulnerable_and_eol_judged(self):
        (inst, v), = self.by_key["a1"].installs
        self.assertEqual((inst.component, inst.version, inst.path), ("demo", "2.3.0", "/opt/demo"))
        self.assertEqual((v.code, v.fix_target), ("vulnerable", "2.4.1"))
        self.assertEqual(codes(self.by_key["a2"]), ["eol"])
        self.assertEqual(self.by_key["a2"].installs[0][1].rule, "eol")
        self.assertEqual(codes(self.by_key["a3"]), ["patched"])
        self.assertEqual(self.errors, 0)
        self.assertEqual(self.stderr, "")

    def test_results_sorted_by_key(self):
        results, _ = assess.assess(self.run, toy_rules)
        self.assertEqual([r.key for r in results], ["a1", "a2", "a3", "a4", "a5"])

    def test_empty_output_is_unknown_without_calling_judge(self):
        seen = []

        def spy(install, asset, evidence):
            seen.append(asset["name"])
            return REAL_JUDGE(install, asset, evidence)

        with mock.patch.object(toy_rules, "judge", side_effect=spy) as judge:
            by_key, errors, _ = run_assess(self.run)
        self.assertTrue(judge.called)
        self.assertEqual(errors, 0)
        self.assertEqual(codes(by_key["a1"]), ["vulnerable"])
        self.assertNotIn("app4.example.test", seen)
        (inst, v), = by_key["a4"].installs
        self.assertEqual((inst.component, inst.source_plugin), ("demo", "900001"))
        self.assertEqual((v.code, v.rule, v.detail),
                         ("unknown", "no-output", "plugin output not retrieved"))

    def test_mixed_installs_kept_per_install(self):
        got = [(i.path, i.version, v.code) for i, v in self.by_key["a5"].installs]
        self.assertEqual(got, [("/opt/demo-old", "2.3.0", "vulnerable"),
                               ("/opt/demo", "2.5.0", "patched")])

    def test_was_row_joins_vm_asset(self):
        a1 = self.by_key["a1"]
        self.assertIn("WAS", a1.sources)
        self.assertIn("VM", a1.sources)
        self.assertEqual(a1.urls, ["https://app1.example.test/"])
        self.assertNotIn("https://app1.example.test/", self.by_key)
        self.assertEqual(len(a1.installs), 1)  # the WAS row adds no install to an asset with one

    def test_credential_state_failed(self):
        self.assertEqual(self.by_key["a3"].credential_state, "failed")
        self.assertEqual(assess.credential_state(self.run.assets["a3"], "a3"), "failed")
        self.assertEqual(self.by_key["a1"].credential_state, "credentialed")
        self.assertEqual(self.by_key["a2"].credential_state, "credentialed")  # agent
        self.assertEqual(self.by_key["a4"].credential_state, "not-credentialed")

    def test_asset_without_assets_entry_built_from_rows(self):
        a5 = self.by_key["a5"].asset
        self.assertEqual(a5["name"], "app5.example.test")
        self.assertEqual(a5["ips"], ["198.51.100.15"])
        self.assertEqual(a5["fqdns"], ["app5.example.test"])
        self.assertEqual(a5["sensors"], ["VM"])
        self.assertEqual(set(a5), set(assess.ASSET_FIELDS))

    def test_asset_keeps_contract_fields_only(self):
        run = self.run._replace(assets=dict(self.run.assets, a1=dict(
            self.run.assets["a1"], auth_output="secret", ips=None)))
        a1 = run_assess(run)[0]["a1"].asset
        self.assertEqual(set(a1), set(assess.ASSET_FIELDS))
        self.assertEqual(a1["ips"], [])

    def test_scalar_asset_list_field_becomes_one_item(self):
        # I5: a string in a list field is one value, never split into characters.
        run = self.run._replace(assets=dict(
            self.run.assets, a2=dict(self.run.assets["a2"], ips="198.51.100.9")))
        a2 = run_assess(run)[0]["a2"]
        self.assertEqual(a2.asset["ips"], ["198.51.100.9"])
        self.assertEqual(plan.exposure_of(a2, toy_rules), (True, True))

    def test_judge_sees_context_cve_findings_and_faq(self):
        seen = {}

        def spy(install, asset, evidence):
            seen[asset["name"]] = evidence
            return REAL_JUDGE(install, asset, evidence)

        with mock.patch.object(toy_rules, "judge", side_effect=spy):
            self.assertEqual(run_assess(self.run)[1], 0)
        ev = seen["app1.example.test"]
        self.assertEqual(ev.context, {"900100": ["Listening on 0.0.0.0:443"]})
        self.assertEqual(sorted(r["plugin_id"] for r in ev.cve_findings), ["900050", "990001"])
        self.assertEqual(ev.faq["impact_ceiling"], {"rce": "medium"})
        self.assertEqual(len(ev.faq["mitigations"]), 2)  # faq.json wins
        self.assertEqual(ev.faq["exploitation"]["public_poc"], True)

    def test_faq_overrides_fixed(self):
        faq = copy.deepcopy(self.run.faq)
        faq["components"]["demo"]["fixed"] = {"2": "2.4.2"}
        seen = []

        def spy(install, asset, evidence):
            seen.append(evidence.faq["fixed"])
            return REAL_JUDGE(install, asset, evidence)

        with mock.patch.object(toy_rules, "judge", side_effect=spy):
            self.assertEqual(run_assess(self.run._replace(faq=faq))[1], 0)
        self.assertTrue(seen)
        self.assertTrue(all(f == {"2": "2.4.2"} for f in seen))
        self.assertEqual(toy_rules.COMPONENTS[0]["fixed"], {"2": "2.4.1"})

    def test_absence_only_patched_becomes_unknown(self):
        with mock.patch.object(toy_rules, "ABSENCE_ONLY", True):
            by_key, _, _ = run_assess(self.run)
        (_, v), = by_key["a3"].installs
        self.assertEqual(v.code, "unknown")
        self.assertTrue(v.detail.startswith("no positive evidence"), v.detail)

    def test_rules_exception_becomes_unknown_and_counted(self):
        run = self.run._replace(findings=self.run.findings + [
            det("a6", "Path : /opt/demo\nVersion : boom")])
        by_key, errors, stderr = run_assess(run)
        self.assertEqual(errors, 1)
        (_, v), = by_key["a6"].installs
        self.assertEqual((v.code, v.rule), ("unknown", "rules-error"))
        self.assertIn("boom", v.detail)
        self.assertIn("WARN: rules error on a6: boom", stderr)
        self.assertEqual(codes(by_key["a1"]), ["vulnerable"])  # the rest of the run is judged

    def test_out_of_vocabulary_code_becomes_unknown(self):
        with mock.patch.object(toy_rules, "judge",
                               return_value=Verdict("safe-ish", "x", [], confidence="sure")):
            by_key, errors, _ = run_assess(self.run)
        (_, v), = by_key["a3"].installs
        self.assertEqual(v.code, "unknown")
        self.assertIn("rules error", v.detail)
        self.assertEqual(v.confidence, "low")
        self.assertEqual(errors, 5)  # one per judged install: a1, a2, a3, a5 x2


class AssessRowTests(unittest.TestCase):
    def assess_rows(self, rows, assets=None):
        return run_assess(assess.Run(rows, assets or {}, [], {}))[0]

    def test_undeclared_detection_plugin_gives_unknown_placeholder(self):
        # M4: a detection row the rules do not declare still keeps the asset visible; it is
        # never silently dropped, because an install may sit behind it.
        by_key = self.assess_rows([det("a6", "Path : /x\nVersion : 2.3.0", plugin_id="123")])
        (inst, v), = by_key["a6"].installs
        self.assertEqual((inst.source_plugin, v.code, v.rule),
                         ("123", "unknown", "no-output"))
        self.assertIn("not declared", v.detail)

    def test_parse_returning_nothing_gives_placeholder(self):
        by_key = self.assess_rows([det("a6", "no install blocks here")])
        (inst, v), = by_key["a6"].installs
        self.assertEqual((v.code, v.rule), ("unknown", "no-output"))

    def test_placeholder_details_distinguish_empty_and_unparsed(self):
        by_key = self.assess_rows([det("a5", ""), det("a6", "no install blocks here")])
        self.assertEqual(by_key["a5"].installs[0][1].detail, "plugin output not retrieved")
        self.assertEqual(by_key["a6"].installs[0][1].detail, "no install found in plugin output")

    def test_truncated_output_with_no_installs_is_unknown_placeholder(self):
        with mock.patch.object(toy_rules, "judge") as judge:
            by_key = self.assess_rows([det("a6", "Demo Server install found.\n... (truncated)")])
        judge.assert_not_called()
        r = by_key["a6"]
        self.assertTrue(r.output_truncated)
        (inst, v), = r.installs
        self.assertEqual((inst.component, inst.source_plugin, inst.truncated),
                         ("demo", "900001", True))
        self.assertEqual((v.code, v.rule, v.detail),
                         ("unknown", "no-output", "plugin output truncated before any install"))

    def test_vm_cve_finding_without_detection_becomes_judged_install(self):
        row = {"asset_id": "a6", "asset": "a6.example.test", "source": "VM", "role": "vulnerable",
               "plugin_id": "900050", "cves": ["CVE-2099-0001"], "version": "2.3.0", "port": "443"}
        seen = []

        def spy(install, asset, evidence):
            seen.append(evidence.cve_findings)
            return REAL_JUDGE(install, asset, evidence)

        with mock.patch.object(toy_rules, "judge", side_effect=spy):
            by_key, errors, _ = run_assess(
                assess.Run([row, dict(row), dict(row, port="8443")], {}, [], {}))
        self.assertEqual(errors, 0)
        got = [(i.component, i.version, i.source_plugin, i.port, v.code)
               for i, v in by_key["a6"].installs]
        self.assertEqual(got, [("demo", "2.3.0", "900050", "443", "vulnerable"),
                               ("demo", "2.3.0", "900050", "8443", "vulnerable")])
        self.assertEqual(len(seen), 2)
        self.assertEqual(len(seen[0]), 3)

    def test_cve_row_without_install_ignored_when_asset_has_installs(self):
        rows = [det("a6", "Path : /opt/demo\nVersion : 2.5.0"),
                {"asset_id": "a6", "source": "VM", "role": "vulnerable", "plugin_id": "900050",
                 "cves": ["CVE-2099-0001"], "version": "2.3.0"}]
        by_key = self.assess_rows(rows)
        self.assertEqual([(i.version, v.code) for i, v in by_key["a6"].installs],
                         [("2.5.0", "patched")])

    def test_cve_row_component_attribution(self):
        other = dict(toy_rules.COMPONENTS[0], id="other", cves=["CVE-2099-0002"],
                     detection_plugins=["900009"])
        base = {"source": "VM", "role": "vulnerable", "version": "2.3.0"}
        rows = [dict(base, asset_id="a4", plugin_id="900009", cves=["CVE-2099-0001"]),
                dict(base, asset_id="a5", plugin_id="900009", cves=[]),
                dict(base, asset_id="a6", plugin_id="777", cves=["CVE-2099-9999"])]
        with mock.patch.object(toy_rules, "COMPONENTS", [toy_rules.COMPONENTS[0], other]):
            by_key = self.assess_rows(rows)
        self.assertEqual(by_key["a4"].installs[0][0].component, "demo")   # CVE match first
        self.assertEqual(by_key["a5"].installs[0][0].component, "other")  # then the plugin
        # Neither matches and the skill has two components: the kit refuses to guess, but
        # the row still becomes an install, so the asset cannot vanish.
        self.assertEqual(by_key["a6"].installs[0][0].component, "")
        self.assertEqual(codes(by_key["a6"]), ["vulnerable"])

    VULN = {"asset_id": "a6", "asset": "a6.example.test", "source": "VM", "role": "vulnerable",
            "plugin_id": "900050", "cves": ["CVE-2099-0001"], "version": "2.3.0", "port": "443"}

    def test_empty_detection_plus_vulnerable_row_is_judged(self):
        by_key, errors, _ = run_assess(assess.Run([det("a6", ""), dict(self.VULN)], {}, [], {}))
        got = [(i.component, i.version, i.port, v.code) for i, v in by_key["a6"].installs]
        self.assertEqual(got, [("demo", "2.3.0", "443", "vulnerable")])
        self.assertEqual(errors, 0)

    def test_placeholder_dropped_when_component_has_parsed_install(self):
        other = dict(toy_rules.COMPONENTS[0], id="other", cves=["CVE-2099-0002"],
                     detection_plugins=["900009"])
        rows = [det("a6", ""), det("a6", "Path : /opt/demo\nVersion : 2.5.0"),
                det("a6", "", plugin_id="900009")]
        with mock.patch.object(toy_rules, "COMPONENTS", [toy_rules.COMPONENTS[0], other]):
            by_key = self.assess_rows(rows)
        got = [(i.component, i.version, v.code) for i, v in by_key["a6"].installs]
        self.assertEqual(got, [("demo", "2.5.0", "patched"), ("other", "", "unknown")])

    def test_placeholder_kept_when_no_vulnerable_row(self):
        rows = [det("a6", ""), dict(self.VULN, role="context", output="Listening on 443")]
        (inst, v), = self.assess_rows(rows)["a6"].installs
        self.assertEqual((inst.component, v.code, v.detail),
                         ("demo", "unknown", "plugin output not retrieved"))

    def test_truncated_flag_survives_r12_replacement(self):
        rows = [det("a6", "Demo Server install found.\n... (truncated)"), dict(self.VULN)]
        r = self.assess_rows(rows)["a6"]
        self.assertTrue(r.output_truncated)
        self.assertEqual([(i.version, v.code) for i, v in r.installs], [("2.3.0", "vulnerable")])

    def test_parse_error_keeps_truncation_and_error_text(self):
        def boom(plugin_id, output):
            raise RuntimeError("bad parse")

        rules = types.SimpleNamespace(COMPONENTS=toy_rules.COMPONENTS,
                                      parse_installs=boom, judge=REAL_JUDGE)
        rows = [det("a6", "garbage\n... (truncated)")]
        with contextlib.redirect_stderr(io.StringIO()):
            by_key, errors, _ = run_assess(assess.Run(rows, {}, [], {}), rules)
        self.assertEqual(errors, 1)
        r = by_key["a6"]
        self.assertTrue(r.output_truncated)  # a crashed parse still records truncation
        (inst, v), = r.installs
        self.assertTrue(inst.truncated)
        self.assertEqual(v.rule, "rules-error")
        self.assertIn("bad parse", v.detail)

    def test_truncated_output_flags_install_and_asset(self):
        by_key = self.assess_rows([det("a6", "Path : /opt/demo\nVersion : 2.3.0\n... (truncated)")])
        r = by_key["a6"]
        self.assertTrue(r.output_truncated)
        (inst, v), = r.installs
        self.assertTrue(inst.truncated)
        self.assertEqual(v.code, "vulnerable")

    def test_repeated_install_merged_keeping_first_plugin_in_detection_order(self):
        comps = [dict(toy_rules.COMPONENTS[0], detection_plugins=["900002", "900001"])]
        rows = [det("a6", "Path : /opt/demo\nVersion : 2.3.0"),
                det("a6", "Path : /opt/demo\nVersion : 2.3.0", plugin_id="900002"),
                det("a6", "Path : /opt/demo\nVersion : 2.5.0", plugin_id="900002")]
        with mock.patch.object(toy_rules, "COMPONENTS", comps):
            by_key = self.assess_rows(rows)
        got = [(i.version, i.source_plugin) for i, _ in by_key["a6"].installs]
        self.assertEqual(got, [("2.3.0", "900002"), ("2.5.0", "900002")])

    def test_package_rows_only_without_detection_row(self):
        pkg = {"role": "package", "plugin_id": "", "plugin_name": "demo-server-2.3.0 package"}
        rows = [det("a5", "Path : /opt/demo\nVersion : 2.5.0"),
                dict(pkg, asset_id="a5"), dict(pkg, asset_id="a6")]
        by_key = self.assess_rows(rows)
        self.assertEqual([(i.version, v.code) for i, v in by_key["a5"].installs],
                         [("2.5.0", "patched")])
        (inst, v), = by_key["a6"].installs
        self.assertEqual((inst.version, inst.package, v.code),
                         ("2.3.0", "demo-server-2.3.0 package", "vulnerable"))

    def test_unjoined_was_row_keys_by_url_and_adds_install(self):
        row = {"source": "WAS", "url": "https://shop.example.test/", "plugin_id": "990001",
               "role": "vulnerable", "cves": ["CVE-2099-0001"], "version": "2.3.0", "port": "443"}
        by_key = self.assess_rows([row])
        r = by_key["https://shop.example.test/"]
        (inst, v), = r.installs
        self.assertEqual((inst.component, inst.version, inst.source_plugin, inst.port),
                         ("demo", "2.3.0", "990001", "443"))
        self.assertEqual(v.code, "vulnerable")
        self.assertEqual(r.credential_state, "not-applicable")
        self.assertEqual(r.asset["name"], "shop.example.test")

    def test_ambiguous_was_join_does_not_join(self):
        rows = [det("a5", "Path : /x\nVersion : 2.5.0", ip="192.0.2.7"),
                det("a6", "Path : /x\nVersion : 2.5.0", ip="192.0.2.7"),
                {"source": "WAS", "url": "https://192.0.2.7/", "plugin_id": "990001",
                 "role": "vulnerable", "version": "2.3.0"}]
        by_key = self.assess_rows(rows)
        self.assertIn("https://192.0.2.7/", by_key)
        self.assertNotIn("WAS", by_key["a5"].sources)


class TwoComponentTests(unittest.TestCase):
    """C1/I1/I2: two components on one asset, shaped like a Log4Shell pair (A is the
    application, B a bundled library with its own detection plugin). Every step is per
    component, so one component's parsed install never hides another's evidence."""

    RULES = None

    @classmethod
    def setUpClass(cls):
        cls.RULES = _two_component_rules()

    A_CVE = {"asset_id": "a6", "asset": "a6.example.test", "source": "VM", "role": "vulnerable",
             "plugin_id": "900050", "cves": ["CVE-2099-0001"], "version": "2.3.0", "port": "443"}
    B_CVE = {"asset_id": "a6", "asset": "a6.example.test", "source": "VM", "role": "vulnerable",
             "plugin_id": "900051", "cves": ["CVE-2099-0002"], "version": "1.0", "port": ""}

    def plan_for(self, rows):
        run = assess.Run(rows, {}, [], {})
        with contextlib.redirect_stderr(io.StringIO()):
            results, errors = assess.assess(run, self.RULES)
        self.assertEqual(errors, 0)
        p = plan.build_plan(results, run, self.RULES, Owners(),
                            datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc), errors)
        return p, {r.key: r for r in results}

    def b_parsed(self):
        return [det("a6", "Path : /opt/lib\nVersion : 1.6", plugin_id="900009")]

    def test_a_cve_row_survives_b_parsed(self):
        p, by_key = self.plan_for(self.b_parsed() + [dict(self.A_CVE)])
        got = {(i.component, i.version, v.code) for i, v in by_key["a6"].installs}
        self.assertEqual(got, {("lib", "1.6", "patched"), ("app", "2.3.0", "vulnerable")})
        self.assertEqual([e["key"] for e in p["items"]], ["a6"])
        self.assertEqual(p["items"][0]["action"], "Update App A to 2.4.1")
        self.assertEqual(p["items"][0]["fix_target"], "2.4.1")
        self.assertEqual(p["coverage"]["by_verdict"]["vulnerable"], 1)
        self.assertEqual(p["coverage"]["by_verdict"]["patched"], 0)

    def test_a_empty_detection_row_and_cve_row_judge_vulnerable(self):
        # The empty row is not evidence of a fix: the component's own CVE row still decides.
        rows = self.b_parsed() + [det("a6", "", plugin_id="900001"), dict(self.A_CVE)]
        p, by_key = self.plan_for(rows)
        got = [(i.component, v.code, v.rule) for i, v in by_key["a6"].installs]
        self.assertEqual(got, [("lib", "patched", "at-or-above-fixed"),
                               ("app", "vulnerable", "below-fixed")])
        self.assertEqual([e["key"] for e in p["items"]], ["a6"])

    def test_a_package_finding_survives_b_parsed(self):
        rows = self.b_parsed() + [{
            "asset_id": "a6", "asset": "a6.example.test", "source": "Cloud", "role": "package",
            "plugin_id": "900002", "plugin_name": "app-a-2.3.0 package", "cves": []}]
        p, by_key = self.plan_for(rows)
        got = {(i.component, i.version, v.code) for i, v in by_key["a6"].installs}
        self.assertEqual(got, {("lib", "1.6", "patched"), ("app", "2.3.0", "vulnerable")})
        self.assertEqual([e["key"] for e in p["items"]], ["a6"])

    def test_both_components_parsed_keeps_both_and_no_duplicate(self):
        rows = self.b_parsed() + [
            det("a6", "Path : /opt/app\nVersion : 2.3.0", plugin_id="900001"),
            dict(self.A_CVE), dict(self.B_CVE)]
        p, by_key = self.plan_for(rows)
        got = {(i.component, i.version, v.code) for i, v in by_key["a6"].installs}
        self.assertEqual(got, {("app", "2.3.0", "vulnerable"), ("lib", "1.6", "patched")})
        self.assertEqual(len(by_key["a6"].installs), 2)
        self.assertEqual(p["coverage"]["by_verdict"]["vulnerable"], 1)

    def test_unparsed_package_row_keeps_asset_visible(self):
        rows = [{"asset_id": "a7", "asset": "a7.example.test", "source": "Cloud",
                 "role": "package", "plugin_id": "900003", "plugin_name": "mystery-9",
                 "cves": ["CVE-2099-0001"]}]
        p, by_key = self.plan_for(rows)
        (inst, v), = by_key["a7"].installs
        self.assertEqual((inst.component, v.rule, v.detail),
                         ("app", "no-output", "package finding not parsed"))
        self.assertEqual([e["key"] for e in p["verify_first"]], ["a7"])
        self.assertEqual(p["coverage"]["by_verdict"]["unknown"], 1)

    def test_package_install_without_component_gets_its_faq(self):
        rules = types.SimpleNamespace(
            COMPONENTS=toy_rules.COMPONENTS,
            parse_installs=lambda plugin_id, output: [Install("", version="2.3.0",
                                                              package=str(output))],
            judge=toy_rules.judge)
        seen = []

        def spy(install, asset, evidence):
            seen.append((install.component, evidence.faq))
            return REAL_JUDGE(install, asset, evidence)

        rows = [{"asset_id": "a6", "source": "Cloud", "role": "package", "plugin_id": "",
                 "plugin_name": "demo-server-2.3.0 package"}]
        with mock.patch.object(rules, "judge", side_effect=spy):
            by_key, errors, _ = run_assess(assess.Run(rows, {}, [], {}), rules)
        self.assertEqual(errors, 0)
        self.assertEqual(seen, [("demo", toy_rules.COMPONENTS[0])])
        self.assertEqual(codes(by_key["a6"]), ["vulnerable"])


def _two_component_rules():
    """Rules for two components with distinct CVEs and detection plugins."""
    fixed = {"app": (2, 4, 1), "lib": (1, 6)}
    field = re.compile(r"^\s*(Path|Version)\s*:\s*(.*?)\s*$")
    terms = {"app": "app-a", "lib": "lib-b"}

    def parse_installs(plugin_id, output):
        if plugin_id == "package":
            for component, term in terms.items():
                m = re.search(re.escape(term) + r"-(\d[\w.]*)", output or "")
                if m:
                    return [Install(component, version=m.group(1), package=str(output))]
            return []
        component = {"900001": "app", "900009": "lib"}.get(plugin_id)
        if not component:
            return []
        out, cur = [], None
        for line in (output or "").splitlines():
            m = field.match(line)
            if not m:
                continue
            if m.group(1) == "Path":
                cur = {"path": m.group(2), "version": ""}
                out.append(cur)
            elif cur is not None:
                cur["version"] = m.group(2)
        return [Install(component, version=i["version"], path=i["path"]) for i in out]

    def judge(install, asset, evidence):
        ev = [Evidence("tenable-plugin", "Tenable VM", install.source_plugin)]
        if install.component not in fixed:
            return Verdict("unknown", "unknown-component", [], detail="no such component")
        target = fixed[install.component]
        parts = tuple(int(p) for p in re.findall(r"\d+", install.version or ""))
        if not parts or parts < target:
            return Verdict("vulnerable", "below-fixed", ev,
                           fix_target=".".join(map(str, target)), confidence="high")
        return Verdict("patched", "at-or-above-fixed", ev, confidence="high")

    return types.SimpleNamespace(
        COMPONENTS=[
            {"id": "app", "name": "App A", "cves": ["CVE-2099-0001"],
             "detection_plugins": ["900001"], "context_plugins": [], "package_terms": ["app-a"],
             "fixed": {"2": "2.4.1"}, "mitigations": [], "impact_ceiling": {}},
            {"id": "lib", "name": "Lib B", "cves": ["CVE-2099-0002"],
             "detection_plugins": ["900009"], "context_plugins": [], "package_terms": ["lib-b"],
             "fixed": {"1": "1.6"}, "mitigations": [], "impact_ceiling": {}},
        ],
        parse_installs=parse_installs, judge=judge, SKILL_NAME="two-tenable",
        SKILL_VERSION="0.0.1", REPORT_TITLE="Two component exposure report",
        FAQ_URL="https://www.example.test/two-faq", SINCE="")


class EnforceTests(unittest.TestCase):
    PLUGIN = Evidence("tenable-plugin", "Tenable VM", "900001")
    ABSENT = Evidence("absence", "rules", "")

    def test_valid_verdict_unchanged(self):
        v = Verdict("patched", "r", [self.PLUGIN], confidence="high")
        self.assertEqual(assess.enforce(v), v)

    def test_safe_needs_positive_evidence(self):
        for code in ("patched", "not-affected"):
            v = assess.enforce(Verdict(code, "r", [self.ABSENT], confidence="high"))
            self.assertEqual(v.code, "unknown")
            self.assertEqual(v.detail, "no positive evidence for %s" % code)
        self.assertEqual(assess.enforce(Verdict("vulnerable", "r", [])).code, "vulnerable")

    def test_bad_confidence_becomes_low(self):
        self.assertEqual(assess.enforce(Verdict("vulnerable", "r", [], confidence="x")).confidence,
                         "low")

    def test_tuple_evidence_is_accepted(self):
        v = Verdict("patched", "r", (self.PLUGIN,), confidence="high")
        self.assertEqual(assess.enforce(v).code, "patched")

    def test_non_sequence_evidence_names_the_real_cause(self):
        v = assess.enforce(Verdict("patched", "r", "900001"))
        self.assertEqual((v.code, v.rule), ("unknown", "rules-error"))
        self.assertIn("evidence is str", v.detail)

    def test_never_raises(self):
        for bad in (None, "patched", 3, Verdict("patched", "r", None), Verdict(None, None, [1])):
            v = assess.enforce(bad)
            self.assertEqual(v.code, "unknown", bad)


class LoadRunTests(unittest.TestCase):
    def test_load_fixture(self):
        run = assess.load_run(RUN)
        self.assertEqual(len(run.findings), 9)
        self.assertIn("a1", run.assets)
        self.assertEqual(run.faq["components"]["demo"]["cves"], ["CVE-2099-0001"])
        self.assertTrue(run.plugins)

    def test_optional_files_default_and_required_files_raise(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "findings.jsonl").write_text('{"asset_id": "a1"}\n\n', encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                assess.load_run(d)
            (Path(d) / "assets.json").write_text("{}", encoding="utf-8")
            run = assess.load_run(d)
        self.assertEqual((run.findings, run.assets, run.plugins, run.faq),
                         ([{"asset_id": "a1"}], {}, [], {}))

    def test_bad_jsonl_line_names_file_and_line(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "findings.jsonl").write_text('{"asset_id": "a1"}\n{oops\n',
                                                    encoding="utf-8")
            (Path(d) / "assets.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError) as cm:
                assess.load_run(d)
        self.assertIn("findings.jsonl", str(cm.exception))
        self.assertIn("line 2", str(cm.exception))

    def test_bad_json_names_the_file(self):
        for name in ("assets.json", "faq.json"):
            with tempfile.TemporaryDirectory() as d, self.subTest(name=name):
                (Path(d) / "findings.jsonl").write_text("", encoding="utf-8")
                (Path(d) / "assets.json").write_text("{}", encoding="utf-8")
                (Path(d) / name).write_text("{not json", encoding="utf-8")
                with self.assertRaises(ValueError) as cm:
                    assess.load_run(d)
                self.assertIn(name, str(cm.exception))


class ComponentFaqTests(unittest.TestCase):
    def test_no_faq_is_a_copy_of_the_component(self):
        got = assess.component_faq(toy_rules, {}, "demo")
        self.assertEqual(got, toy_rules.COMPONENTS[0])
        got["fixed"]["2"] = "9"
        self.assertEqual(toy_rules.COMPONENTS[0]["fixed"], {"2": "2.4.1"})

    def test_empty_faq_values_do_not_override(self):
        faq = {"components": {"demo": {"fixed": {}, "mitigations": None, "cves": ["CVE-2099-0002"]}}}
        got = assess.component_faq(toy_rules, faq, "demo")
        self.assertEqual(got["fixed"], {"2": "2.4.1"})
        self.assertEqual(got["mitigations"], toy_rules.COMPONENTS[0]["mitigations"])
        self.assertEqual(got["cves"], ["CVE-2099-0002"])

    def test_faq_not_mutated(self):
        faq = json.loads((RUN / "faq.json").read_text(encoding="utf-8"))
        before = copy.deepcopy(faq)
        assess.component_faq(toy_rules, faq, "demo")["exploitation"]["kev"] = True
        self.assertEqual(faq, before)



class AdvisoryWiringTests(unittest.TestCase):
    """assess passes the run's vendor feeds to judge; a failed feed never makes an install safe."""

    RHEL9_PKG = "php-cli-8.0.30-3.el9_6.x86_64"  # a base build the fixture Red Hat feed fixes
    CVE = "CVE-2026-109618"

    def run_with_feeds(self, edit_index=None) -> Path:
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copytree(RUN, d, dirs_exist_ok=True)
        shutil.copytree(ADVISORIES, d / "advisories")
        if edit_index:
            path = d / "advisories" / "index.json"
            index = json.loads(path.read_text(encoding="utf-8"))
            edit_index(index)
            path.write_text(json.dumps(index), encoding="utf-8")
        return d

    def spy_evidence(self, run):
        seen = []

        def spy(install, asset, evidence):
            seen.append(evidence.advisories)
            return REAL_JUDGE(install, asset, evidence)

        with mock.patch.object(toy_rules, "judge", side_effect=spy):
            run_assess(run)
        self.assertTrue(seen)
        return seen

    def test_no_advisories_folder_passes_none(self):
        run = assess.load_run(RUN, toy_rules)
        self.assertIsNone(run.advisories)
        self.assertEqual(set(map(id, self.spy_evidence(run))), {id(None)})

    def test_advisories_folder_loaded_and_passed_to_judge(self):
        run = assess.load_run(self.run_with_feeds(), toy_rules)
        self.assertIsInstance(run.advisories, Advisories)
        self.assertEqual(run.advisories.modules, ("demo-server",))  # COMPONENTS package_terms
        self.assertEqual(len(run.advisories.sources()), 6)
        self.assertEqual([s["error"] for s in run.advisories.failed_sources()], ["HTTP 429"])
        self.assertEqual({id(a) for a in self.spy_evidence(run)}, {id(run.advisories)})

    def feed_judge(self, install, asset, evidence):
        """Patched only on a vendor fixed record; everything else rests on no evidence."""
        recs = []
        if evidence.advisories is not None:
            recs = [r for r in evidence.advisories.lookup(
                Distro("rhel", "9", None), self.RHEL9_PKG, "base", self.CVE)
                if r.status == "fixed"]
        ev = [Evidence("vendor-feed", r.source, r.advisory_id, r.url, expected=r.fixed_version,
                       fetched_at=r.fetched_at) for r in recs]
        return Verdict("patched", "vendor-fix", ev, confidence="high")

    def judged(self, run) -> set:
        with mock.patch.object(toy_rules, "judge", side_effect=self.feed_judge):
            by_key, _, _ = run_assess(run)
        return {v.code for r in by_key.values() for _, v in r.installs if v.rule == "vendor-fix"}

    def test_vendor_fix_record_can_back_patched(self):
        self.assertEqual(self.judged(assess.load_run(self.run_with_feeds(), toy_rules)),
                         {"patched"})

    def test_failed_or_missing_feed_never_reads_as_safe(self):
        def fail_redhat(index):
            for e in index:
                if e["source"] == "redhat":
                    e["status"], e["error"] = "failed", "HTTP 503"

        failed = assess.load_run(self.run_with_feeds(fail_redhat), toy_rules)
        self.assertIn("redhat", [s["source"] for s in failed.advisories.failed_sources()])
        self.assertEqual(self.judged(failed), {"unknown"})
        self.assertEqual(self.judged(assess.load_run(RUN, toy_rules)), {"unknown"})
        d = self.run_with_feeds()
        (d / "advisories" / "index.json").unlink()  # the fetch never finished
        unfinished = assess.load_run(d, toy_rules)
        self.assertEqual([s["source"] for s in unfinished.advisories.failed_sources()], ["index"])
        self.assertEqual(self.judged(unfinished), {"unknown"})

    def test_run_built_without_advisories_still_assesses(self):
        _, errors, _ = run_assess(assess.Run([det("a6", "Path : /x\nVersion : 2.3.0\n")],
                                             {}, [], {}))
        self.assertEqual(errors, 0)


if __name__ == "__main__":
    unittest.main()

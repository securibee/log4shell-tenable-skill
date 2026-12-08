import contextlib
import io
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from exposure_kit import assess, plan, render
from exposure_kit.advisories import Advisories
from exposure_kit.model import Evidence, Verdict
from exposure_kit.owners import Owners
from exposure_kit.schema import load_schema, validate
from tests import toy_rules

RUN = Path(__file__).parent / "fixtures" / "run"
KIT = Path(__file__).resolve().parent.parent
GENERATED = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
REAL_JUDGE = toy_rules.judge


def make_plan(run=None, rules=toy_rules, owners=None, rules_errors=None):
    run = run or assess.load_run(RUN)
    with contextlib.redirect_stderr(io.StringIO()):
        results, errors = assess.assess(run, rules)
    errors = errors if rules_errors is None else rules_errors
    return plan.build_plan(results, run, rules, owners or Owners(), GENERATED, errors), results


def entries(p):
    return {e["key"]: e for e in p["items"] + p["verify_first"]}


class PlanFixtureTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.results = make_plan()
        self.by_key = entries(self.plan)

    def test_plan_validates_against_schema(self):
        self.assertEqual(validate(self.plan, load_schema()), [])
        self.assertEqual(self.plan["schema_version"], "2.0")
        self.assertEqual(self.plan["generated_at"], GENERATED.isoformat())

    def test_public_ip_vulnerable_is_first(self):
        a1 = self.by_key["a1"]
        self.assertEqual((a1["bucket"], a1["rank"]), ("FIRST", 1))
        self.assertEqual((a1["action"], a1["fix_target"]), ("Upgrade demo to 2.4.1", "2.4.1"))
        self.assertTrue(a1["flags"]["internet_facing"])
        self.assertTrue(a1["flags"]["possible_compromise"])
        self.assertEqual(a1["compromise_note"],
                         "Assume compromise; check for exploitation since 2099-01-01.")
        self.assertTrue(a1["reason"].startswith("internet-facing (WAS)"), a1["reason"])
        self.assertEqual(a1["context"], {"aes": 870, "acr": 8, "apa_level": "high",
                                         "last_seen": "2026-12-01T08:30:00.000Z"})
        self.assertEqual(a1["url"], "https://app1.example.test/")
        self.assertEqual(a1["verification"], {"rescan": True, "plugins_should_stop": ["900001"]})
        self.assertNotIn("next_step", a1)

    def test_compromise_note_without_since(self):
        for since in ("", "  ", None):
            with mock.patch.object(toy_rules, "SINCE", since):
                p, _ = make_plan()
            by_key = entries(p)
            self.assertEqual(by_key["a1"]["compromise_note"],
                             "Assume compromise; check for signs of exploitation.", since)
            self.assertEqual(by_key["a2"]["compromise_note"], "")
            for e in p["items"] + p["verify_first"]:
                self.assertNotIn("since .", e["compromise_note"])
            self.assertEqual(validate(p, load_schema()), [])

    def test_internal_eol_is_next_by_default(self):
        a2 = self.by_key["a2"]
        self.assertEqual(a2["bucket"], "NEXT")
        self.assertFalse(a2["flags"]["internet_facing"])
        self.assertTrue(a2["flags"]["serves_requests"])
        self.assertEqual(a2["compromise_note"], "")
        self.assertEqual(a2["reason"], "no public IP recorded, ACR 7")
        self.assertEqual(a2["action"], "Upgrade to a supported demo line")

    def test_ranks_run_across_buckets(self):
        self.assertEqual([(e["key"], e["bucket"], e["rank"]) for e in self.plan["items"]],
                         [("a1", "FIRST", 1), ("a5", "FIRST", 2), ("a2", "NEXT", 3)])

    def test_exposure_hook_false_moves_to_soon(self):
        hook = lambda install, asset: {"internet_facing": None, "serves_requests": False}
        with mock.patch.object(toy_rules, "exposure", hook, create=True):
            p, _ = make_plan()
        a2 = entries(p)["a2"]
        self.assertEqual(a2["bucket"], "SOON")
        self.assertFalse(a2["flags"]["serves_requests"])
        self.assertIn("no sign it serves requests", a2["reason"])
        self.assertEqual(entries(p)["a1"]["bucket"], "FIRST")  # None keeps the public-IP default
        self.assertEqual(validate(p, load_schema()), [])

    def test_exposure_hook_none_never_lowers(self):
        with mock.patch.object(toy_rules, "exposure", lambda i, a: {"serves_requests": None},
                               create=True):
            p, _ = make_plan()
        self.assertEqual(entries(p)["a2"]["bucket"], "NEXT")
        self.assertEqual(entries(p)["a1"]["bucket"], "FIRST")

    def test_exposure_hook_true_raises_internal_to_first(self):
        with mock.patch.object(toy_rules, "exposure", lambda i, a: {"internet_facing": True},
                               create=True):
            p, _ = make_plan()
        self.assertEqual(entries(p)["a2"]["bucket"], "FIRST")

    def test_was_overrides_hook_serves_requests_false(self):
        hook = lambda i, a: {"internet_facing": False, "serves_requests": False}
        with mock.patch.object(toy_rules, "exposure", hook, create=True):
            p, _ = make_plan()
        a1, a2 = entries(p)["a1"], entries(p)["a2"]
        self.assertFalse(a1["flags"]["internet_facing"])  # an explicit False lowers the default
        self.assertTrue(a1["flags"]["serves_requests"])   # but a WAS finding keeps it serving (R16)
        self.assertEqual(a1["bucket"], "NEXT")
        self.assertEqual(a2["bucket"], "SOON")            # no WAS finding: the hook's False holds

    def test_exposure_hook_error_falls_back_to_default(self):
        def boom(install, asset):
            raise RuntimeError("boom")

        err = io.StringIO()
        with mock.patch.object(toy_rules, "exposure", boom, create=True), \
                contextlib.redirect_stderr(err):
            p, _ = make_plan()
        self.assertEqual(entries(p)["a2"]["bucket"], "NEXT")
        self.assertEqual(entries(p)["a1"]["bucket"], "FIRST")
        # one warning and one rules error per actionable install (a1, a2, a5), not per lookup
        self.assertEqual(err.getvalue().count("WARN: rules error on a2: exposure: boom"), 1)
        self.assertEqual(p["coverage"]["rules_errors"], 3)

    def test_mixed_asset_actionable_wins(self):
        a5 = self.by_key["a5"]
        self.assertIn(a5, self.plan["items"])
        self.assertEqual(a5["action"], "Upgrade demo to 2.4.1")
        self.assertEqual([(i["path"], i["verdict"]) for i in a5["installs"]],
                         [("/opt/demo-old", "vulnerable"), ("/opt/demo", "patched")])

    def test_unknown_only_goes_to_verify_first_with_next_step(self):
        a4 = self.by_key["a4"]
        self.assertEqual([e["key"] for e in self.plan["verify_first"]], ["a4"])
        self.assertEqual((a4["bucket"], a4["rank"], a4["action"], a4["fix_target"]),
                         ("VERIFY", None, None, None))
        self.assertEqual(a4["next_step"], "Configure credentialed scans and rescan")
        self.assertEqual(a4["reason"], "Unknown – verify")
        self.assertEqual(a4["compromise_note"], "")

    def test_patched_only_counted_not_listed(self):
        self.assertNotIn("a3", self.by_key)
        cov = self.plan["coverage"]
        self.assertEqual(cov["by_verdict"]["patched"], 1)
        self.assertEqual(cov["by_verdict"], {"vulnerable": 2, "eol": 1, "no-vendor-fix": 0,
                                             "mitigated": 0, "unknown": 1, "likely-patched": 0,
                                             "patched": 1, "not-affected": 0, "conflict": 0})

    def test_unowned_and_eol_flags(self):
        a1, a2 = self.by_key["a1"], self.by_key["a2"]
        self.assertEqual((a1["owner"], a1["owner_source"]), ("web-team", "tag:Owner"))
        self.assertFalse(a1["flags"]["unowned"])
        self.assertFalse(a1["flags"]["eol"])
        self.assertEqual((a2["owner"], a2["owner_source"]), ("", "unassigned"))
        self.assertTrue(a2["flags"]["unowned"])
        self.assertTrue(a2["flags"]["eol"])
        cov = self.plan["coverage"]
        self.assertEqual(cov["eol_assets"], 1)
        self.assertEqual(cov["unowned_actionable"], 2)  # a2 and a5
        self.assertEqual(cov["by_owner_source"], {"owner-file": 0, "unassigned": 3, "tag:Owner": 2})

    def test_owner_file_wins(self):
        owners = Owners({"hostname": {"db2": "dba-team"}})
        p, _ = make_plan(owners=owners)
        a2 = entries(p)["a2"]
        self.assertEqual((a2["owner"], a2["owner_source"]), ("dba-team", "owner-file"))
        self.assertFalse(a2["flags"]["unowned"])
        self.assertEqual(p["coverage"]["unowned_actionable"], 1)

    def test_mitigated_buckets_like_vulnerable(self):
        def judge(install, asset, evidence):
            v = REAL_JUDGE(install, asset, evidence)
            if v.code in ("vulnerable", "eol"):
                return v._replace(code="mitigated", detail="admin endpoint disabled")
            return v

        with mock.patch.object(toy_rules, "judge", judge):
            p, _ = make_plan()
        by_key = entries(p)
        self.assertEqual([(e["key"], e["bucket"]) for e in p["items"]],
                         [("a1", "FIRST"), ("a5", "FIRST"), ("a2", "NEXT")])
        self.assertTrue(by_key["a2"]["reason"].endswith("; mitigation: admin endpoint disabled"),
                        by_key["a2"]["reason"])
        self.assertEqual(by_key["a2"]["action"], "Upgrade to a supported demo line")
        self.assertEqual(by_key["a2"]["installs"][0]["verdict_detail"], "admin endpoint disabled")
        self.assertEqual(p["coverage"]["by_verdict"]["mitigated"], 3)
        self.assertEqual(validate(p, load_schema()), [])

    def test_action_fallback_per_verdict(self):
        cases = [
            ("vulnerable", "2.4.1", "Update Demo Server to 2.4.1"),
            ("vulnerable", "", "Apply the vendor fix for Demo Server"),
            ("eol", "", "Upgrade Demo Server off the end-of-life release line"),
            ("no-vendor-fix", "", "No vendor fix yet for Demo Server: apply the interim "
                                  "mitigations and isolate the asset"),
            ("mitigated", "", "Keep the mitigation in place, then apply the vendor fix for "
                              "Demo Server"),
        ]
        for code, target, action in cases:
            def judge(install, asset, evidence, code=code, target=target):
                return Verdict(code, "x", [Evidence("tenable-plugin", "Tenable VM", "900001")],
                               action="", fix_target=target)

            with self.subTest(code=code, target=target), \
                    mock.patch.object(toy_rules, "judge", judge):
                p, _ = make_plan()
                self.assertEqual({e["action"] for e in p["items"]}, {action})
                self.assertEqual({e["fix_target"] for e in p["items"]},
                                 {target or "CVE-2099-0001"})
                self.assertEqual(validate(p, load_schema()), [])

    def test_rules_action_wins_over_fallback(self):
        def judge(install, asset, evidence):
            return Verdict("no-vendor-fix", "x",
                           [Evidence("tenable-plugin", "Tenable VM", "900001")],
                           action="Disable the admin endpoint")

        with mock.patch.object(toy_rules, "judge", judge):
            p, _ = make_plan()
        self.assertEqual({e["action"] for e in p["items"]}, {"Disable the admin endpoint"})

    def test_handoff_written_for_failed_credentials(self):
        self.assertEqual(self.plan["handoffs"], [
            {"target": "auth-failure-analyzer", "reason": "credentials failed",
             "file": "handoffs/auth-followup.txt", "asset_ids": ["a3"]}])
        text = plan.auth_followup(self.results)
        self.assertTrue(text.startswith(plan.AUTH_URL + "\n"))
        self.assertIn("Plugin 104410, 1 host. Example: analyze auth failures on a3", text)
        self.assertIn("a3\tapp3.example.test\t198.51.100.13\t104410", text)

    def test_no_handoff_without_failed_credentials(self):
        results = [r for r in self.results if r.credential_state != "failed"]
        self.assertEqual(plan.handoffs(results), [])
        self.assertIn("No hosts with failed credentials.", plan.auth_followup(results))

    def test_skill_block_has_kit_version(self):
        version = (KIT / "KIT_VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(plan.kit_version(), version)
        self.assertEqual(self.plan["skill"], {"name": "demo-tenable", "version": "0.0.1",
                                              "kit_version": version})

    def test_missing_kit_version_is_an_error_not_an_empty_string(self):
        missing = Path(tempfile.mkdtemp()) / "skill" / "exposure_kit" / "plan.py"
        self.addCleanup(shutil.rmtree, missing.parents[2], True)
        with mock.patch.object(plan, "__file__", str(missing)):
            with self.assertRaisesRegex(ValueError, r"KIT_VERSION is missing"):
                plan.kit_version()

    def test_components_block(self):
        (c,) = self.plan["components"]
        self.assertEqual(c, {
            "id": "demo", "name": "Demo Server", "cves": ["CVE-2099-0001"],
            "fixed": {"2": "2.4.1"}, "faq_url": "https://www.example.test/demo-faq",
            "exploitation": {"in_the_wild": False, "kev": False, "kev_date": "",
                             "public_poc": True, "as_of": "2026-12-02"},
            "interim_mitigations": ["Disable the demo admin endpoint.",
                                    "Block /admin at the reverse proxy."],
            "impact_ceiling": {"rce": "medium"}})
        self.assertEqual(self.by_key["a1"]["interim_mitigations"], c["interim_mitigations"])

    def test_components_without_faq_fill_nulls(self):
        p, _ = make_plan(run=assess.load_run(RUN)._replace(faq={}))
        (c,) = p["components"]
        self.assertEqual(c["exploitation"], {"in_the_wild": None, "kev": None, "kev_date": "",
                                             "public_poc": None, "as_of": ""})
        self.assertEqual(c["faq_url"], toy_rules.FAQ_URL)
        self.assertEqual(c["interim_mitigations"], ["Disable the demo admin endpoint."])
        faq_source = next(x for x in p["sources"] if x["source"] == "tenable-faq")
        self.assertEqual(faq_source["status"], "skipped")
        self.assertTrue(faq_source["error"])
        self.assertEqual(validate(p, load_schema()), [])

    def test_sources(self):
        self.assertEqual([(x["source"], x["status"]) for x in self.plan["sources"]],
                         [("tenable-hexa", "ok"), ("tenable-faq", "ok")])
        faq = self.plan["sources"][1]
        self.assertEqual((faq["url"], faq["fetched_at"], faq["error"]),
                         ("https://www.example.test/demo-faq", "2026-12-02T09:00:00Z", ""))

    def test_sources_publish_each_vendor_feed_and_warn_on_failures(self):
        adv = Advisories([
            {"source": "redhat", "cve": "CVE-2099-0001", "url": "https://example.test/rh",
             "fetched_at": "2026-12-02T09:00:00Z", "status": "ok", "error": None},
            {"source": "osv", "cve": "", "url": "https://example.test/osv",
             "fetched_at": "2026-12-02T09:00:00Z", "status": "failed", "error": "HTTP 429"},
            {"source": "alpine", "cve": "", "url": "", "fetched_at": "",
             "status": "skipped", "error": None}], [])
        p, _ = make_plan(run=assess.load_run(RUN)._replace(advisories=adv))
        got = [(x["source"], x["status"], x["error"]) for x in p["sources"]]
        self.assertEqual(got, [("tenable-hexa", "ok", ""), ("tenable-faq", "ok", ""),
                               ("redhat", "ok", ""), ("osv", "failed", "HTTP 429"),
                               ("alpine", "skipped", "")])
        self.assertEqual(render.warnings(p), ["WARN: HTTP 429"])
        self.assertEqual(validate(p, load_schema()), [])

    def test_empty_run_reports_hexa_as_skipped(self):
        run = assess.Run([], {}, [], {})
        with contextlib.redirect_stderr(io.StringIO()):
            results, errors = assess.assess(run, toy_rules)
        p = plan.build_plan(results, run, toy_rules, Owners(), GENERATED, errors)
        self.assertEqual(p["sources"][0]["status"], "skipped")
        self.assertIn("no findings", p["sources"][0]["error"])
        self.assertEqual(validate(p, load_schema()), [])

    def test_flags_normalised(self):
        a1 = self.by_key["a1"]["flags"]
        self.assertIsNone(a1["unpatched_scan"])  # fixture has "", the schema wants bool or null
        self.assertEqual(a1["credential_state"], "credentialed")
        self.assertFalse(a1["stale"])
        self.assertFalse(a1["output_truncated"])

    def test_stale_after_thirty_days(self):
        with contextlib.redirect_stderr(io.StringIO()):
            results, _ = assess.assess(assess.load_run(RUN), toy_rules)
        later = datetime(2027, 1, 15, tzinfo=timezone.utc)
        p = plan.build_plan(results, assess.load_run(RUN), toy_rules, Owners(), later)
        self.assertTrue(entries(p)["a1"]["flags"]["stale"])

    def test_unpatched_scan_off_adds_next_step(self):
        run = assess.load_run(RUN)
        run.assets["a4"]["unpatched_scan"] = False
        p, _ = make_plan(run=run)
        self.assertEqual(entries(p)["a4"]["next_step"],
                         "Configure credentialed scans and rescan; "
                         "turn on Scan for Unpatched Vulnerabilities")
        self.assertIs(entries(p)["a4"]["flags"]["unpatched_scan"], False)

    def test_failed_credentials_unknown_points_to_analyzer(self):
        run = assess.load_run(RUN)
        run.assets["a4"]["auth_plugins"] = [104410]
        p, results = make_plan(run=run)
        self.assertEqual(entries(p)["a4"]["next_step"],
                         "Run Auth Failure Analyzer: analyze auth failures on a4")
        self.assertEqual(p["handoffs"][0]["asset_ids"], ["a3", "a4"])

    def test_conflict_and_likely_patched_next_steps(self):
        for code, step in (("conflict", "Resolve conflicting evidence"),
                           ("likely-patched",
                            "Rescan with credentials after the next plugin update to confirm")):
            def judge(install, asset, evidence, code=code):
                return Verdict(code, "x", [Evidence("tenable-plugin", "Tenable VM", "900001")])

            with self.subTest(code=code), mock.patch.object(toy_rules, "judge", judge):
                p, _ = make_plan()
                self.assertEqual(p["items"], [])
                self.assertEqual(entries(p)["a1"]["next_step"], step)

    def test_verification_carries_only_numeric_tenable_plugin_ids(self):
        # The fake-ID case, sharpened: non-plugin evidence and non-numeric references (a
        # vendor advisory ID) never become a plugins_should_stop entry.
        def judge(install, asset, evidence):
            return Verdict("vulnerable", "x", [
                Evidence("tenable-plugin", "Tenable VM", "ALSA-2026:1"),
                Evidence("vendor-feed", "redhat", "900002"),
                Evidence("tenable-plugin", "Tenable VM", "900001")])

        with mock.patch.object(toy_rules, "judge", judge):
            p, _ = make_plan()
        for key in ("a1", "a2", "a5"):
            self.assertEqual(entries(p)[key]["verification"]["plugins_should_stop"],
                             ["900001"], key)

    def test_unknown_next_step_does_not_advise_credentials_when_they_worked(self):
        def judge(install, asset, evidence):
            return Verdict("unknown", "x", [Evidence("tenable-plugin", "Tenable VM", "900001")])

        with mock.patch.object(toy_rules, "judge", judge):
            p, _ = make_plan()
        # a2 is credentialed (Nessus Agent), a4 has no credentials at all.
        self.assertEqual(entries(p)["a2"]["next_step"],
                         "Rescan the host and review the detection plugin output")
        self.assertEqual(entries(p)["a4"]["next_step"], "Configure credentialed scans and rescan")

    def test_asset_without_installs_counted_by_credential_state_only(self):
        run = assess.load_run(RUN)
        # A context row alone gives the asset no install, so only its credential state counts.
        row = {"asset_id": "a7", "asset": "a7.example.test", "ip": "192.0.2.7", "source": "VM",
               "plugin_id": "900100", "role": "context", "output": "Listening on 0.0.0.0:443"}
        run = run._replace(findings=run.findings + [row])
        p, results = make_plan(run=run)
        self.assertIn("a7", {r.key for r in results})
        self.assertNotIn("a7", entries(p))
        cov = p["coverage"]
        self.assertEqual(sum(cov["by_credential_state"].values()), 6)
        self.assertEqual(sum(cov["by_verdict"].values()), 5)
        self.assertEqual(sum(cov["by_owner_source"].values()), 5)
        self.assertEqual(validate(p, load_schema()), [])

    def test_output_truncated_assets(self):
        run = assess.load_run(RUN)
        findings = [dict(r) for r in run.findings]
        for r in findings:
            if r["asset_id"] == "a2" and r["role"] == "detection":
                r["output"] += "\n... (truncated)"
        p, _ = make_plan(run=run._replace(findings=findings))
        self.assertEqual(p["coverage"]["output_truncated_assets"], ["a2"])
        a2 = entries(p)["a2"]
        self.assertTrue(a2["flags"]["output_truncated"])
        self.assertTrue(a2["installs"][0]["truncated"])

    # --- cross-checks (R9 and Task 2 review) ---

    def plans_with_errors(self):
        """(plan, expected coverage.rules_errors): the value passed in plus hook errors (R15)."""
        yield self.plan, 0
        with mock.patch.object(toy_rules, "exposure",
                               lambda i, a: {"serves_requests": False}, create=True):
            yield make_plan(rules_errors=3)[0], 3

        def boom(install, asset):
            raise RuntimeError("boom")

        with mock.patch.object(toy_rules, "exposure", boom, create=True), \
                contextlib.redirect_stderr(io.StringIO()):
            yield make_plan(rules_errors=2)[0], 2 + 3  # one per actionable install: a1, a2, a5

    def all_plans(self):
        for p, _ in self.plans_with_errors():
            yield p

    def test_items_and_verify_first_invariants(self):
        for p in self.all_plans():
            ranks = [e["rank"] for e in p["items"]]
            self.assertEqual(ranks, list(range(1, len(p["items"]) + 1)))
            order = [plan.BUCKETS.index(e["bucket"]) for e in p["items"]]
            self.assertEqual(order, sorted(order))
            for e in p["items"]:
                self.assertIn(e["bucket"], plan.BUCKETS)
                self.assertIs(type(e["rank"]), int)
                self.assertIsInstance(e["action"], str)
                self.assertIsInstance(e["fix_target"], str)
                self.assertNotIn("next_step", e)
            for e in p["verify_first"]:
                self.assertEqual(e["bucket"], "VERIFY")
                self.assertIsNone(e["rank"])
                self.assertIsNone(e["action"])
                self.assertIsNone(e["fix_target"])
                self.assertIsInstance(e["next_step"], str)
                self.assertTrue(e["next_step"])

    def test_install_components_exist(self):
        for p in self.all_plans():
            ids = {c["id"] for c in p["components"]}
            for e in p["items"] + p["verify_first"]:
                for i in e["installs"]:
                    self.assertIn(i["component"], ids)

    def test_coverage_counts_consistent(self):
        for p, errors in self.plans_with_errors():
            cov = p["coverage"]
            for b in plan.BUCKETS:
                self.assertEqual(cov["by_bucket"][b],
                                 sum(1 for e in p["items"] if e["bucket"] == b))
            self.assertEqual(cov["by_bucket"]["VERIFY"], len(p["verify_first"]))
            self.assertEqual(sum(cov["by_credential_state"].values()), len(self.results))
            self.assertEqual(cov["rules_errors"], errors)
        self.assertEqual(self.plan["coverage"]["by_bucket"],
                         {"FIRST": 2, "NEXT": 1, "SOON": 0, "VERIFY": 1})


class ExposureOfTests(unittest.TestCase):
    def setUp(self):
        with contextlib.redirect_stderr(io.StringIO()):
            results, _ = assess.assess(assess.load_run(RUN), toy_rules)
        self.by_key = {r.key: r for r in results}

    def test_kit_default(self):
        self.assertEqual(plan.exposure_of(self.by_key["a1"], toy_rules), (True, True))
        self.assertEqual(plan.exposure_of(self.by_key["a2"], toy_rules), (False, True))
        self.assertEqual(plan.bucket(self.by_key["a4"], toy_rules), "VERIFY")
        self.assertEqual(plan.bucket(self.by_key["a3"], toy_rules), "VERIFY")

    def test_private_ip_not_internet_facing(self):
        r = self.by_key["a2"]
        r = r._replace(asset=dict(r.asset, ips=["10.0.0." + "5"]))
        self.assertFalse(plan.exposure_of(r, toy_rules)[0])

    def test_any_install_answer_wins(self):
        answers = iter([{"serves_requests": False}, {"serves_requests": True}])
        r = self.by_key["a5"]
        r = r._replace(installs=[(r.installs[0][0], r.installs[0][1])] * 2)
        with mock.patch.object(toy_rules, "exposure", lambda i, a: next(answers), create=True):
            self.assertEqual(plan.exposure_of(r, toy_rules), (True, True))

    def test_truncated_output_keeps_serves_requests(self):
        r = self.by_key["a2"]._replace(output_truncated=True)
        with mock.patch.object(toy_rules, "exposure", lambda i, a: {"serves_requests": False},
                               create=True):
            self.assertEqual(plan.bucket(r, toy_rules), "NEXT")


if __name__ == "__main__":
    unittest.main()

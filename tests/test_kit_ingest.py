import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from exposure_kit import collect, ingest
from tests import toy_rules

FIX = Path(__file__).parent / "fixtures" / "hexa"
PAGE = (FIX / "outputs-page.txt").read_text(encoding="utf-8")
PLUGINS = (FIX / "plugin-search.txt").read_text(encoding="utf-8")
FINDINGS_CVE = (FIX / "findings-cve.txt").read_text(encoding="utf-8")
FINDINGS_ENUM = (FIX / "findings-enum.txt").read_text(encoding="utf-8")
ASSET_SEARCH = (FIX / "asset-search.txt").read_text(encoding="utf-8")
ASSET_INFO = (FIX / "asset-info.txt").read_text(encoding="utf-8")

A1 = "00000000-0000-4000-8000-000000000001"
A2 = "00000000-0000-4000-8000-000000000002"

T0 = "2099-01-01T10:00:00.000Z"
T1 = "2099-01-01T10:05:00.000Z"
EARLY = "2099-01-01T09:00:00.000Z"


def wrap(text):
    """The envelope the Hexa tools return: one JSON object with a ``result`` string."""
    return json.dumps({"result": text})


def flt(*clauses):
    return json.dumps([{"property": p, "operator": o, "value": v} for p, o, v in clauses])


class Transcript:
    """Writes Claude Code session records: a tool_use, then its tool_result."""

    def __init__(self, path: Path):
        self.path = path
        self.n = 0
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")

    def _write(self, record):
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def call(self, tool, args, text, ts=T1, server="tenable", is_error=False,
             tur="same", content=None):
        self.n += 1
        tid = "toolu_%04d" % self.n
        self._write({"type": "assistant", "timestamp": ts, "message": {"content": [
            {"type": "tool_use", "id": tid, "name": "mcp__%s__%s" % (server, tool),
             "input": args}]}})
        block = {"type": "tool_result", "tool_use_id": tid,
                 "content": text if content is None else content}
        if is_error:
            block["is_error"] = True
        record = {"type": "user", "timestamp": ts, "message": {"content": [block]}}
        if tur is not None:
            record["toolUseResult"] = text if tur == "same" else tur
        self._write(record)
        return tid

    def bash(self, command, ts=T0):
        self.n += 1
        self._write({"type": "assistant", "timestamp": ts, "message": {"content": [
            {"type": "tool_use", "id": "toolu_b%04d" % self.n, "name": "Bash",
             "input": {"command": command}}]}})


class IngestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.run_dir = root / "reports" / "2099-01-01-1000"
        ingest.start_run(self.run_dir, now=T0)
        self.t = Transcript(root / "projects" / "proj" / "sess.jsonl")

    def _ingest(self):
        return ingest.ingest(self.run_dir, [self.t.path], toy_rules.COMPONENTS)

    def _json(self, name):
        return json.loads((self.run_dir / name).read_text(encoding="utf-8"))

    def _rows(self):
        path = self.run_dir / "findings.jsonl"
        return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l]

    def test_plugin_search_writes_plugins_json(self):
        self.t.call("plugins_search_plugins", {"cve": "CVE-2099-0001", "page": 1}, wrap(PLUGINS))
        got = self._ingest()
        self.assertEqual(got["ingested"], 1)
        self.assertEqual({p["plugin_id"] for p in self._json("plugins.json")},
                         {"900001", "900002"})

    def test_enumeration_is_routed_by_the_detection_id_filter(self):
        self.t.call("plugins_search_plugins", {"cve": "CVE-2099-0001"}, wrap(PLUGINS))
        self.t.call("tenable_one_search_findings", {"filters": flt(
            ("finding_detection_id", "contains", ["900001"]),
            ("state", "!=", ["FIXED"]))}, wrap(FINDINGS_ENUM))
        got = self._ingest()
        self.assertEqual(self._json("enumerated.json"), {"900001": [A1, A2]})
        self.assertIn("kind=enum", got["lines"][-1])
        self.assertIn("name_filter=applied", got["lines"][-1])

    def test_filters_given_as_a_list_route_the_same(self):
        self.t.call("tenable_one_search_findings", {"filters": json.loads(flt(
            ("finding_detection_id", "contains", ["900001"])))}, wrap(FINDINGS_ENUM))
        self._ingest()
        self.assertIn("900001", self._json("enumerated.json"))

    def test_cve_search_takes_the_cve_and_product_from_the_call(self):
        self.t.call("tenable_one_search_findings", {"filters": flt(
            ("finding_cves", "=", ["CVE-2099-0001"]),
            ("product", "=", ["TENABLE:WAS"]))}, wrap(FINDINGS_CVE))
        self._ingest()
        rows = self._rows()
        self.assertEqual({r["role"] for r in rows}, {"vulnerable"})
        self.assertEqual({r["source"] for r in rows}, {"WAS"})
        self.assertEqual(rows[0]["cves"], ["CVE-2099-0001"])

    def test_package_search_is_cloud(self):
        self.t.call("tenable_one_search_findings", {"filters": flt(
            ("finding_name", "contains", ["demo-server"]),
            ("sensor_type", "=", ["CONSEC", "CLOUD_SCAN"]),
            ("state", "!=", ["FIXED"]))}, wrap(FINDINGS_CVE))
        self._ingest()
        self.assertEqual({(r["role"], r["source"]) for r in self._rows()}, {("package", "Cloud")})

    def test_outputs_take_the_role_from_the_rules(self):
        self.t.call("workbenches_get_vulnerability_outputs", {"plugin_id": 900001}, wrap(PAGE))
        self.t.call("workbenches_get_vulnerability_outputs",
                    {"plugin_id": "900100", "age": 7}, wrap(PAGE))
        got = self._ingest()
        roles = {(r["plugin_id"], r["role"]) for r in self._rows()}
        self.assertEqual(roles, {("900001", "detection"), ("900100", "context")})
        self.assertIn("more_outputs=", got["lines"][0])

    def test_outputs_for_a_plugin_the_rules_do_not_name_are_unrouted(self):
        self.t.call("workbenches_get_vulnerability_outputs", {"plugin_id": 555}, wrap(PAGE))
        got = self._ingest()
        self.assertEqual((got["ingested"], got["unrouted"]), (0, 1))
        self.assertFalse((self.run_dir / "findings.jsonl").exists())

    def test_unpatched_scan_plugin_is_context_and_reduced(self):
        text = PAGE.replace("Plugin Output:", "Plugin Output:\nScan name : secret-acct\n"
                            "Scan for Unpatched Vulnerabilities : no", 1)
        self.t.call("workbenches_get_vulnerability_outputs", {"plugin_id": 19506}, wrap(text))
        self._ingest()
        dump = (self.run_dir / "findings.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("secret-acct", dump)
        self.assertEqual({r["role"] for r in self._rows()}, {"context"})

    def test_auth_and_http_searches_become_signals(self):
        self.t.call("tenable_one_search_findings", {"filters": flt(
            ("finding_detection_id", "contains", ["141118"]),
            ("finding_severity", "=", ["INFO"]))}, wrap(FINDINGS_ENUM))
        self.t.call("tenable_one_search_findings", {"filters": flt(
            ("finding_detection_id", "contains", ["10107"]),
            ("finding_severity", "=", ["INFO"]))}, wrap(FINDINGS_ENUM))
        self._ingest()
        signals = self._json("signals.json")
        self.assertEqual(signals[A1], {"auth_plugins": [141118], "http_service": True})
        self.assertFalse((self.run_dir / "enumerated.json").exists())

    def test_asset_info_and_asset_searches(self):
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, wrap(ASSET_INFO))
        self.t.call("tenable_one_search_assets", {"filters": flt(
            ("asset_id", "=", [A1, A2]))}, wrap(ASSET_SEARCH))
        self.t.call("tenable_one_search_assets", {"filters": flt(
            ("apa_asset_critical_paths_count", ">", ["0"]))}, wrap(ASSET_SEARCH))
        self.t.call("tenable_one_search_assets", {"filters": flt(
            ("apa_asset_high_paths_count", ">", ["0"]))}, wrap(ASSET_SEARCH))
        self.t.call("tenable_one_search_assets", {"filters": flt(
            ("sources", "=", ["NESSUS_AGENT"]))}, wrap(ASSET_SEARCH))
        got = self._ingest()
        self.assertEqual(got["ingested"], 5)
        self.assertIn(A1, self._json("asset-info.json"))
        self.assertIn(A1, self._json("scores.json"))
        self.assertEqual(self._json("signals.json")[A1], {"apa_level": "critical", "agent": True})

    def test_an_asset_search_it_cannot_classify_is_unrouted(self):
        self.t.call("tenable_one_search_assets", {"tag": "Owner:Payments"}, wrap(ASSET_SEARCH))
        got = self._ingest()
        self.assertEqual(got["unrouted"], 1)
        self.assertFalse((self.run_dir / "signals.json").exists())

    def test_second_ingest_adds_nothing(self):
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, wrap(ASSET_INFO))
        self.assertEqual(self._ingest()["ingested"], 1)
        again = self._ingest()
        self.assertEqual((again["ingested"], again["seen"]), (0, 1))

    def test_calls_before_the_run_started_are_ignored(self):
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, wrap(ASSET_INFO), ts=EARLY)
        got = self._ingest()
        self.assertEqual(got["ingested"], 0)
        self.assertFalse((self.run_dir / "asset-info.json").exists())

    def test_any_server_name_works(self):
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, wrap(ASSET_INFO),
                    server="hexa_prod")
        self.assertEqual(self._ingest()["ingested"], 1)

    def test_non_tenable_tools_are_ignored(self):
        self.t.call("search_issues", {"q": "x"}, "irrelevant", server="github")
        got = self._ingest()
        self.assertEqual((got["ingested"], got["unrouted"]), (0, 0))

    def test_error_results_are_reported_not_ingested(self):
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, "HTTP 429 Too Many Requests",
                    is_error=True)
        got = self._ingest()
        self.assertEqual((got["ingested"], got["errors"]), (0, 1))
        self.assertIn("error", got["lines"][0])

    def test_an_errored_call_is_retried_on_the_next_ingest(self):
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, "HTTP 429", is_error=True)
        self._ingest()
        again = self._ingest()
        self.assertEqual((again["errors"], again["seen"]), (1, 0))

    def test_result_saved_to_a_file_is_read_from_the_file(self):
        saved = self.t.path.parent / "sess" / "tool-results" / "big.txt"
        saved.parent.mkdir(parents=True)
        saved.write_text(wrap(ASSET_INFO), encoding="utf-8")
        note = ("Error: result (165,293 characters) exceeds maximum allowed tokens. Output has "
                "been saved to %s.\nFormat: JSON with schema: {result: string}" % saved)
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, note)
        got = self._ingest()
        self.assertEqual((got["ingested"], got["errors"]), (1, 0))
        self.assertIn(A1, self._json("asset-info.json"))

    def test_persisted_output_preview_uses_the_full_result(self):
        preview = "<persisted-output>\nOutput too large (71.8KB). Full output saved to: /x.txt"
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, wrap(ASSET_INFO),
                    content=preview)
        self.assertEqual(self._ingest()["ingested"], 1)

    def test_a_saved_file_outside_the_session_folder_is_refused(self):
        outside = Path(self._tmp.name) / "elsewhere.txt"
        outside.write_text(wrap(ASSET_INFO), encoding="utf-8")
        note = "Error: result exceeds maximum allowed tokens. Output has been saved to %s." % outside
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, note)
        got = self._ingest()
        self.assertEqual((got["ingested"], got["errors"]), (0, 1))

    def test_content_blocks_are_joined_when_there_is_no_tool_use_result(self):
        self.t.call("workbenches_get_asset_info", {"asset_id": A1}, None, tur=None,
                    content=[{"type": "text", "text": wrap(ASSET_INFO)}])
        self.assertEqual(self._ingest()["ingested"], 1)

    def test_plugins_are_merged_before_enumerations_in_the_same_pass(self):
        self.t.call("tenable_one_search_findings", {"filters": flt(
            ("finding_detection_id", "contains", ["900001"]))}, wrap(FINDINGS_ENUM))
        self.t.call("plugins_search_plugins", {"cve": "CVE-2099-0001"}, wrap(PLUGINS))
        self._ingest()
        self.assertEqual(self._json("enumerated.json"), {"900001": [A1, A2]})

    def test_ingest_without_start_run_is_refused(self):
        with self.assertRaisesRegex(ValueError, "start"):
            ingest.ingest(Path(self._tmp.name) / "nope", [self.t.path], toy_rules.COMPONENTS)


class FindTranscriptTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.run_dir = self.root / "reports" / "demo-tenable-reports" / "2099-01-01-1000"
        ingest.start_run(self.run_dir, now=T0)
        self.projects = self.root / "projects"

    def test_finds_the_session_that_started_the_run(self):
        mine = Transcript(self.projects / "a" / "s1.jsonl")
        mine.bash("python3 -m exposure_kit.collect start ~/x/demo-tenable-reports/2099-01-01-1000")
        Transcript(self.projects / "b" / "s2.jsonl").bash("ls")
        self.assertEqual(ingest.find_transcripts(self.run_dir, self.projects), [mine.path])

    def test_a_session_that_only_mentions_the_run_is_not_it(self):
        Transcript(self.projects / "a" / "s1.jsonl").bash(
            "ls ~/x/demo-tenable-reports/2099-01-01-1000")
        self.assertEqual(ingest.find_transcripts(self.run_dir, self.projects), [])

    def test_two_sessions_that_started_the_run_are_both_returned(self):
        for name in ("s1", "s2"):
            Transcript(self.projects / name / "t.jsonl").bash(
                "python3 -m exposure_kit.collect start demo-tenable-reports/2099-01-01-1000")
        self.assertEqual(len(ingest.find_transcripts(self.run_dir, self.projects)), 2)

    def test_old_transcripts_are_skipped(self):
        old = Transcript(self.projects / "a" / "s1.jsonl")
        old.bash("python3 -m exposure_kit.collect start demo-tenable-reports/2099-01-01-1000")
        then = time.time() - 10 * 86400
        os.utime(old.path, (then, then))
        self.assertEqual(ingest.find_transcripts(self.run_dir, self.projects, now=time.time()), [])


class IngestCliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name) / "run"

    def _cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = collect.main(argv)
        return code, out.getvalue().strip(), err.getvalue().strip()

    def test_start_then_ingest_prints_a_total_line(self):
        code, out, _ = self._cli(["start", str(self.run_dir)])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("run="))
        t = Transcript(Path(self._tmp.name) / "s.jsonl")
        t.call("workbenches_get_asset_info", {"asset_id": A1}, wrap(ASSET_INFO),
               ts="2999-01-01T00:00:00Z")
        code, out, _ = self._cli(["ingest", str(self.run_dir), "--rules", "tests.toy_rules",
                                  "--transcript", str(t.path)])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[-1],
                         "ingested=1 seen=0 unrouted=0 errors=0 transcripts=1")

    def test_ingest_refuses_two_candidate_transcripts(self):
        self._cli(["start", str(self.run_dir)])
        projects = Path(self._tmp.name) / "projects"
        for name in ("s1", "s2"):
            Transcript(projects / name / "t.jsonl").bash(
                "python3 -m exposure_kit.collect start %s" % self.run_dir)
        code, _, err = self._cli(["ingest", str(self.run_dir), "--rules", "tests.toy_rules",
                                  "--projects", str(projects)])
        self.assertEqual(code, 2)
        self.assertIn("more than one session", err)

    def test_ingest_with_no_transcript_found_fails(self):
        self._cli(["start", str(self.run_dir)])
        code, _, err = self._cli(["ingest", str(self.run_dir), "--rules", "tests.toy_rules",
                                  "--projects", str(Path(self._tmp.name) / "none")])
        self.assertEqual(code, 2)
        self.assertIn("no session transcript", err)


if __name__ == "__main__":
    unittest.main()

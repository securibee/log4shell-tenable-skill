import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from exposure_kit import collect

FIX = Path(__file__).parent / "fixtures" / "hexa"
PAGE = (FIX / "outputs-page.txt").read_text(encoding="utf-8")
LIMITED = (FIX / "outputs-limited.txt").read_text(encoding="utf-8")
PLUGINS = (FIX / "plugin-search.txt").read_text(encoding="utf-8")
FINDINGS_CVE = (FIX / "findings-cve.txt").read_text(encoding="utf-8")
FINDINGS_ENUM = (FIX / "findings-enum.txt").read_text(encoding="utf-8")
FINDINGS_ENUM2 = (FIX / "findings-enum2.txt").read_text(encoding="utf-8")
ASSET_SEARCH = (FIX / "asset-search.txt").read_text(encoding="utf-8")
ASSET_INFO = (FIX / "asset-info.txt").read_text(encoding="utf-8")

A1 = "00000000-0000-4000-8000-000000000001"
A2 = "00000000-0000-4000-8000-000000000002"
A3 = "00000000-0000-4000-8000-000000000003"

UNPATCHED = """\
Output 1:
Hosts:
Host: Hostname: app01.example.test, Asset ID: %s, IPv4: 192.0.2.10, Last Seen: 2026-12-01T08:30:00.000Z
Plugin Output:

Scan name : X
Scan for Unpatched Vulnerabilities : no

Output 2:
Hosts:
Host: Hostname: db01.example.test, Asset ID: %s, IPv4: 198.51.100.20, Last Seen: 2026-11-30T21:45:00.000Z
Plugin Output:

Scan for Unpatched Vulnerabilities : no

Output 3:
Hosts:
Host: Hostname: other01, IPv4: 203.0.113.30, Last Seen: 2026-12-02T03:00:00.000Z
Plugin Output:

Scan for Unpatched Vulnerabilities : yes
""" % (A1, A2)


def rows(run):
    path = Path(run) / "findings.jsonl"
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


class CollectTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name)

    def test_rows_have_contract_shape(self):
        added = collect.append_outputs(self.run_dir, "900001", "detection", PAGE)
        self.assertEqual(added, 4)
        r = rows(self.run_dir)
        self.assertEqual(len(r), 4)
        first = r[0]
        self.assertEqual(
            list(first),
            ["asset_id", "asset", "ip", "fqdn", "url", "source", "plugin_id", "plugin_name",
             "cves", "role", "state", "output", "version", "port", "last_seen"],
        )
        self.assertEqual(first["ip"], "192.0.2.10")
        self.assertEqual(first["fqdn"], "app01.example.test")
        self.assertEqual(first["source"], "VM")
        self.assertEqual(first["role"], "detection")
        self.assertEqual(first["cves"], [])
        self.assertEqual(first["last_seen"], "2026-12-01T08:30:00.000Z")
        self.assertIn("Version : 1.2.3", first["output"])
        self.assertEqual(r[2]["output"].rstrip().splitlines()[-1], "... (truncated)")
        self.assertEqual(r[3]["asset_id"], "")
        self.assertEqual(r[3]["asset"], "web03")

    def test_append_twice_is_idempotent(self):
        first = collect.append_outputs(self.run_dir, "900001", "detection", PAGE)
        second = collect.append_outputs(self.run_dir, "900001", "detection", PAGE)
        self.assertEqual(first, 4)
        self.assertEqual(second, 0)
        self.assertEqual(len(rows(self.run_dir)), 4)

    def test_other_plugin_is_not_a_duplicate(self):
        collect.append_outputs(self.run_dir, "900001", "detection", PAGE)
        self.assertEqual(collect.append_outputs(self.run_dir, "900002", "context", PAGE), 4)

    def test_torn_last_line_is_skipped_and_append_continues(self):
        (self.run_dir / "findings.jsonl").write_text(
            '{"asset_id": "torn-ok", "plugin_id": "900001"}\n{"asset_id": "tor', encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            added = collect.append_outputs(self.run_dir, "900001", "detection", PAGE)
        self.assertEqual(added, 4)  # the fragment does not stop the append
        self.assertIn("line 2 is not valid JSON", err.getvalue())
        text = (self.run_dir / "findings.jsonl").read_text(encoding="utf-8")
        self.assertIn('tor\n{"asset_id"', text)  # the torn line ends; new rows start fresh
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(collect.append_outputs(self.run_dir, "900001", "detection", PAGE), 0)

    def test_auth_plugin_output_never_written(self):
        collect.append_outputs(self.run_dir, "141118", "context", PAGE)
        r = rows(self.run_dir)
        self.assertEqual(len(r), 4)
        self.assertTrue(all(x["output"] == "" for x in r))
        self.assertNotIn("Version", (self.run_dir / "findings.jsonl").read_text(encoding="utf-8"))

    def _page_19506(self, body):
        return (
            "Output 1:\nHosts:\nHost: Hostname: app01.example.test, "
            "Asset ID: 00000000-0000-4000-8000-000000000001, IPv4: 192.0.2.10, "
            "First Seen: 2026-01-05T10:00:00.000Z, Last Seen: 2026-12-01T08:30:00.000Z\n"
            "Plugin Output:\n" + body + "\n"
        )

    def test_unpatched_scan_output_reduced_to_one_line(self):
        page = self._page_19506(
            "Scan name : X\n"
            "Scan policy used : Y\n"
            "Credentialed checks : yes, as 'svc-account' via ssh\n"
            "Scan for Unpatched Vulnerabilities : no\n"
        )
        self.assertEqual(collect.append_outputs(self.run_dir, "19506", "context", page), 1)
        r = rows(self.run_dir)
        self.assertEqual(r[0]["output"], "Scan for Unpatched Vulnerabilities : no")
        text = (self.run_dir / "findings.jsonl").read_text(encoding="utf-8")
        for banned in ("svc-account", "Scan name", "Scan policy"):
            self.assertNotIn(banned, text)
        # Same line from a different scan is a duplicate once redacted.
        again = self._page_19506("Scan name : Z\nScan for Unpatched Vulnerabilities : no\n")
        self.assertEqual(collect.append_outputs(self.run_dir, "19506", "context", again), 0)

    def test_unpatched_scan_line_absent_writes_empty(self):
        page = self._page_19506("Scan name : X\nCredentialed checks : yes, as 'svc-account'\n")
        collect.append_outputs(self.run_dir, "19506", "context", page)
        self.assertEqual(rows(self.run_dir)[0]["output"], "")
        text = (self.run_dir / "findings.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("svc-account", text)

    def test_merge_plugins_dedupes_and_adds_source(self):
        self.assertEqual(collect.merge_plugins(self.run_dir, PLUGINS), 3)
        self.assertEqual(collect.merge_plugins(self.run_dir, PLUGINS), 0)
        plugins = json.loads((self.run_dir / "plugins.json").read_text(encoding="utf-8"))
        self.assertEqual([p["source"] for p in plugins], ["VM", "VM", "WAS"])
        self.assertEqual(plugins[2]["published"], "2026-11-02")

    def _cli(self, argv, stdin):
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out):
            code = collect.main(argv)
        return code, out.getvalue().strip()

    def test_cli_prints_added_and_marker(self):
        code, out = self._cli(
            ["outputs", str(self.run_dir), "--plugin", "900001", "--role", "detection"], PAGE
        )
        self.assertEqual((code, out), (0, "added=4 more_outputs=yes limited=no"))
        code, out = self._cli(
            ["outputs", str(self.run_dir), "--plugin", "900001", "--role", "detection", "--source", "VM"],
            PAGE.replace("... and 4 more outputs", ""),
        )
        self.assertEqual((code, out), (0, "added=0 more_outputs=no limited=no"))

    def test_cli_plugins(self):
        code, out = self._cli(["plugins", str(self.run_dir)], PLUGINS)
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads((self.run_dir / "plugins.json").read_text(encoding="utf-8"))), 3)


class MarkerRegressionTests(unittest.TestCase):
    """The trailing "... limited to the first 10 findings" line used to stay on the last
    output, so the same host's output from another page was a different row."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name)

    def test_limited_marker_page_is_idempotent(self):
        self.assertEqual(collect.append_outputs(self.run_dir, "900001", "detection", LIMITED), 2)
        self.assertEqual(collect.append_outputs(self.run_dir, "900001", "detection", LIMITED), 0)
        self.assertNotIn("limited to the first",
                         (self.run_dir / "findings.jsonl").read_text(encoding="utf-8"))

    def test_marked_and_plain_page_dedupe_together(self):
        marked = LIMITED
        plain = LIMITED.replace("\n... limited to the first 10 findings\n", "")
        self.assertEqual(collect.append_outputs(self.run_dir, "900001", "detection", marked), 2)
        self.assertEqual(collect.append_outputs(self.run_dir, "900001", "detection", plain), 0)
        rows = [json.loads(l) for l in (self.run_dir / "findings.jsonl").read_text(
            encoding="utf-8").splitlines() if l.strip()]
        self.assertTrue(rows[1]["output"].rstrip().endswith("... (truncated)"))


class FindingsCollectTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name)

    def test_cve_rows_take_the_cve_from_the_search(self):
        got = collect.collect_findings(self.run_dir, FINDINGS_CVE, "cve", cve="CVE-2099-0001")
        self.assertEqual((got["added"], got["fixed"], got["more"]), (2, 1, False))
        r = rows(self.run_dir)
        self.assertEqual(len(r), 2)  # the FIXED finding is skipped
        first = r[0]
        self.assertEqual(list(first), ["asset_id", "asset", "ip", "fqdn", "url", "source",
                                       "plugin_id", "plugin_name", "cves", "role", "state",
                                       "output", "version", "port", "last_seen"])
        self.assertEqual(first["asset_id"], A1)
        self.assertEqual(first["cves"], ["CVE-2099-0001"])
        self.assertEqual(first["plugin_name"], "Example Product Remote Code Execution")
        self.assertEqual((first["role"], first["state"]), ("vulnerable", "ACTIVE"))
        self.assertEqual((first["asset"], first["ip"], first["output"]), ("", "", ""))
        self.assertEqual(r[1]["state"], "RESURFACED")

    def test_second_cve_merges_into_the_same_row(self):
        collect.collect_findings(self.run_dir, FINDINGS_CVE, "cve", cve="CVE-2099-0001")
        collect.collect_findings(self.run_dir, FINDINGS_CVE, "cve", cve="CVE-2099-0002")
        r = rows(self.run_dir)
        self.assertEqual(len(r), 2)
        self.assertEqual(r[0]["cves"], ["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(collect.collect_findings(
            self.run_dir, FINDINGS_CVE, "cve", cve="CVE-2099-0002")["added"], 0)

    def test_cve_without_a_cve_is_refused(self):
        with self.assertRaisesRegex(ValueError, "one CVE per call"):
            collect.collect_findings(self.run_dir, FINDINGS_CVE, "cve")

    def test_enum_records_assets_and_keeps_only_the_plugin_name(self):
        collect.merge_plugins(self.run_dir, PLUGINS)  # 900001: Example Product Detection
        got = collect.collect_findings(self.run_dir, FINDINGS_ENUM, "enum", plugin_id="900001")
        self.assertEqual((got["added"], got["fixed"], got["name_filter"]), (2, 1, "applied"))
        self.assertFalse((self.run_dir / "findings.jsonl").exists())  # enum writes no row
        enumerated = json.loads((self.run_dir / "enumerated.json").read_text(encoding="utf-8"))
        self.assertEqual(enumerated, {"900001": [A1, A2]})  # A3 is another plugin's name
        self.assertEqual(collect.collect_findings(
            self.run_dir, FINDINGS_ENUM, "enum", plugin_id="900001")["added"], 0)

    def test_enum_without_a_plugin_name_says_so(self):
        got = collect.collect_findings(self.run_dir, FINDINGS_ENUM, "enum", plugin_id="900001")
        self.assertEqual(got["name_filter"], "missing")
        self.assertEqual(json.loads((self.run_dir / "enumerated.json").read_text(
            encoding="utf-8"))["900001"], [A1, A2, A3])

    def test_enum_needs_a_plugin(self):
        with self.assertRaisesRegex(ValueError, "--plugin"):
            collect.collect_findings(self.run_dir, FINDINGS_ENUM, "enum")

    def test_package_rows_are_cloud(self):
        got = collect.collect_findings(self.run_dir, FINDINGS_CVE, "package", source="Cloud")
        self.assertEqual(got["added"], 2)
        r = rows(self.run_dir)
        self.assertEqual([x["role"] for x in r], ["package", "package"])
        self.assertEqual({x["source"] for x in r}, {"Cloud"})
        self.assertEqual(r[0]["cves"], [])
        self.assertEqual(r[0]["plugin_name"], "Example Product Remote Code Execution")


class AssetFileTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name)

    def _json(self, name):
        return json.loads((self.run_dir / name).read_text(encoding="utf-8"))

    def test_asset_info_merges_and_is_idempotent(self):
        self.assertEqual(collect.collect_asset_info(self.run_dir, ASSET_INFO),
                         {"assets": 3, "added": 3})
        self.assertEqual(collect.collect_asset_info(self.run_dir, ASSET_INFO)["added"], 0)
        info = self._json("asset-info.json")
        self.assertEqual(info[A1]["name"], "app01.example.test")
        self.assertEqual(info[A1]["ips"], ["192.0.2.10", "192.168.122.1"])
        self.assertIsNone(info[A3]["agent"])

    def test_scores_merge(self):
        got = collect.collect_scores(self.run_dir, ASSET_SEARCH)
        self.assertEqual((got["assets"], got["added"], got["more"]), (3, 3, False))
        self.assertEqual(collect.collect_scores(self.run_dir, ASSET_SEARCH)["added"], 0)
        scores = self._json("scores.json")
        self.assertEqual(scores[A1], {"aes": 836, "acr": 7, "name": "app01.example.test"})
        self.assertEqual(scores[A3], {"aes": None, "acr": None, "name": "db01.example.test"})

    def test_auth_signal_keeps_ids_only(self):
        got = collect.collect_signals(self.run_dir, ASSET_SEARCH, "auth", "141118")
        self.assertEqual((got["signal"], got["assets"]), ("auth", 3))
        collect.collect_signals(self.run_dir, ASSET_SEARCH, "auth", "10394")
        signals = self._json("signals.json")
        self.assertEqual(signals[A1]["auth_plugins"], [10394, 141118])
        text = (self.run_dir / "signals.json").read_text(encoding="utf-8")
        for banned in ("Username", "password", "Plugin Output"):
            self.assertNotIn(banned, text)

    def test_http_and_agent_signals(self):
        collect.collect_signals(self.run_dir, ASSET_SEARCH, "http")
        collect.collect_signals(self.run_dir, FINDINGS_CVE, "agent")
        signals = self._json("signals.json")
        self.assertTrue(signals[A1]["http_service"])
        self.assertTrue(signals[A1]["agent"])
        self.assertNotIn("agent", signals[A3])  # a FIXED finding is not presence

    def test_apa_high_then_critical_never_downgrades(self):
        collect.collect_signals(self.run_dir, ASSET_SEARCH, "apa-high")
        collect.collect_signals(self.run_dir, FINDINGS_CVE, "apa-critical")
        signals = self._json("signals.json")
        self.assertEqual(signals[A1]["apa_level"], "critical")
        self.assertEqual(signals[A2]["apa_level"], "critical")
        self.assertEqual(signals[A3]["apa_level"], "high")
        collect.collect_signals(self.run_dir, ASSET_SEARCH, "apa-high")
        self.assertEqual(self._json("signals.json")[A1]["apa_level"], "critical")


class BuildAssetsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name)

    def _json(self, name):
        return json.loads((self.run_dir / name).read_text(encoding="utf-8"))

    def _seed(self):
        collect.merge_plugins(self.run_dir, PLUGINS)
        collect.collect_asset_info(self.run_dir, ASSET_INFO)
        collect.append_outputs(self.run_dir, "900001", "detection", LIMITED)
        collect.collect_findings(self.run_dir, FINDINGS_ENUM, "enum", plugin_id="900001")
        collect.collect_findings(self.run_dir, FINDINGS_ENUM2, "enum", plugin_id="900002")
        collect.collect_scores(self.run_dir, ASSET_SEARCH)
        collect.collect_signals(self.run_dir, ASSET_SEARCH, "apa-high")
        collect.collect_signals(self.run_dir, FINDINGS_CVE, "apa-critical")
        collect.collect_signals(self.run_dir, ASSET_SEARCH, "auth", "141118")
        collect.collect_signals(self.run_dir, ASSET_SEARCH, "http")
        collect.append_outputs(self.run_dir, "19506", "context", UNPATCHED)

    def test_build_assets_merges_every_source(self):
        self._seed()
        got = collect.build_assets(self.run_dir)
        assets = self._json("assets.json")
        self.assertEqual(sorted(assets), sorted([A1, A2, A3, "other01|203.0.113.30"]))
        self.assertEqual(got["detection_rows"], 1)  # A3, reached by no output window

        a1 = assets[A1]
        self.assertEqual(a1["name"], "app01.example.test")
        self.assertEqual(a1["ips"], ["192.0.2.10", "192.168.122.1"])
        self.assertEqual(a1["fqdns"], ["app01.example.test"])
        self.assertEqual(a1["os"], "Example Linux 9.5")
        self.assertEqual(a1["sensors"], ["VM"])
        self.assertEqual((a1["aes"], a1["acr"]), (836, 7))
        self.assertEqual(a1["apa_level"], "critical")
        self.assertEqual(a1["auth_plugins"], [141118])
        self.assertIs(a1["http_service"], True)
        self.assertIs(a1["unpatched_scan"], False)  # its own 19506 row

        a2 = assets[A2]
        self.assertEqual(a2["fqdns"], ["db01.example.test"])
        self.assertEqual(a2["sensors"], ["VM", "agent"])
        self.assertIs(a2["unpatched_scan"], False)

        a3 = assets[A3]
        self.assertEqual(a3["name"], "web01")
        self.assertEqual(a3["ips"], [])
        self.assertEqual(a3["sensors"], ["WAS"])
        self.assertIsNone(a3["aes"])
        self.assertEqual(a3["apa_level"], "high")
        self.assertIs(a3["unpatched_scan"], True)  # exact Last Seen match, no own row

    def test_build_assets_is_idempotent_and_keeps_owner_tag(self):
        self._seed()
        collect.build_assets(self.run_dir)
        assets = self._json("assets.json")
        assets[A1]["owner_tag"] = {"category": "Owner", "value": "team-a"}
        (self.run_dir / "assets.json").write_text(json.dumps(assets), encoding="utf-8")
        before = (self.run_dir / "findings.jsonl").read_text(encoding="utf-8")
        got = collect.build_assets(self.run_dir)
        self.assertEqual(got["detection_rows"], 0)
        self.assertEqual((self.run_dir / "findings.jsonl").read_text(encoding="utf-8"), before)
        self.assertEqual(self._json("assets.json")[A1]["owner_tag"],
                         {"category": "Owner", "value": "team-a"})

    def test_conflicting_last_seen_match_is_null(self):
        collect.collect_asset_info(self.run_dir, ASSET_INFO)
        page = (
            "Output 1:\nHosts:\nHost: Hostname: x1, IPv4: 203.0.113.1, "
            "Last Seen: 2026-12-02T03:00:00.000Z\nPlugin Output:\n\n"
            "Scan for Unpatched Vulnerabilities : yes\n\n"
            "Output 2:\nHosts:\nHost: Hostname: x2, IPv4: 203.0.113.2, "
            "Last Seen: 2026-12-02T03:00:00.000Z\nPlugin Output:\n\n"
            "Scan for Unpatched Vulnerabilities : no\n"
        )
        collect.append_outputs(self.run_dir, "19506", "context", page)
        collect.collect_findings(self.run_dir, FINDINGS_ENUM2, "enum", plugin_id="900001")
        collect.build_assets(self.run_dir)
        self.assertIsNone(self._json("assets.json")[A3]["unpatched_scan"])

    def test_name_falls_back_to_the_asset_search(self):
        collect.collect_scores(self.run_dir, ASSET_SEARCH)
        collect.collect_findings(self.run_dir, FINDINGS_ENUM2, "enum", plugin_id="900001")
        collect.build_assets(self.run_dir)
        self.assertEqual(self._json("assets.json")[A3]["name"], "db01.example.test")


class CollectCliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name)

    def _cli(self, argv, stdin):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = collect.main(argv)
        return code, out.getvalue().strip(), err.getvalue().strip()

    def test_findings_summaries(self):
        code, out, _ = self._cli(
            ["findings", str(self.run_dir), "--kind", "cve", "--cve", "CVE-2099-0001"],
            FINDINGS_CVE)
        self.assertEqual(code, 0)
        self.assertEqual(out, "kind=cve added=2 fixed=1 assets=2 more=no")

    def test_enum_summary_says_when_the_name_filter_is_missing(self):
        code, out, _ = self._cli(
            ["findings", str(self.run_dir), "--kind", "enum", "--plugin", "900001"],
            FINDINGS_ENUM)
        self.assertEqual(code, 0)
        self.assertEqual(
            out, "kind=enum added=3 fixed=1 assets=3 more=no name_filter=missing")

    def test_asset_info_and_scores_summaries(self):
        code, out, _ = self._cli(["asset-info", str(self.run_dir)], ASSET_INFO)
        self.assertEqual((code, out), (0, "assets=3 added=3"))
        code, out, _ = self._cli(["scores", str(self.run_dir)], ASSET_SEARCH)
        self.assertEqual((code, out), (0, "assets=3 added=3 more=no"))

    def test_signal_summaries(self):
        code, out, _ = self._cli(["signals", str(self.run_dir), "--auth", "141118"], ASSET_SEARCH)
        self.assertEqual((code, out), (0, "signal=auth plugin=141118 assets=3 added=3 more=no"))
        code, out, err = self._cli(["signals", str(self.run_dir)], ASSET_SEARCH)
        self.assertEqual(code, 2)
        self.assertIn("exactly one signal flag", err)

    def test_assets_summary(self):
        self._cli(["asset-info", str(self.run_dir)], ASSET_INFO)
        code, out, _ = self._cli(["assets", str(self.run_dir)], "")
        self.assertEqual(code, 0)
        self.assertEqual(out, "assets=0 detection_rows=0 auth=0 unpatched=0 critical=0 high=0")


if __name__ == "__main__":
    unittest.main()

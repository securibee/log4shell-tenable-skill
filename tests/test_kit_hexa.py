import unittest
from pathlib import Path

from exposure_kit import hexa

FIX = Path(__file__).parent / "fixtures" / "hexa"


def read(name):
    return (FIX / name).read_text(encoding="utf-8")


class HostLineTests(unittest.TestCase):
    def test_host_line_ip_list_with_commas(self):
        h = hexa.parse_host_line(
            "Host: Hostname: app01.example.test, Asset ID: 00000000-0000-4000-8000-000000000001, "
            "IPv4: 127.0.0.1, 169.254.1.1, 192.0.2.10, First Seen: 2026-01-05T10:00:00.000Z, "
            "Last Seen: 2026-12-01T08:30:00.000Z"
        )
        self.assertEqual(h["ips"], ["127.0.0.1", "169.254.1.1", "192.0.2.10"])
        self.assertEqual(hexa.choose_ip(h["ips"]), "192.0.2.10")
        self.assertEqual(h["asset"], "app01.example.test")
        self.assertEqual(h["asset_id"], "00000000-0000-4000-8000-000000000001")
        self.assertEqual(h["first_seen"], "2026-01-05T10:00:00.000Z")
        self.assertEqual(h["last_seen"], "2026-12-01T08:30:00.000Z")

    def test_host_line_ipv6_label_not_in_ips(self):
        h = hexa.parse_host_line(
            "Hostname: db01.example.test, Asset ID: 00000000-0000-4000-8000-000000000003, "
            "IPv4: 198.51.100.20, IPv6: 2001:db8::20, First Seen: a, Last Seen: b"
        )
        self.assertEqual(h["ips"], ["198.51.100.20"])
        self.assertEqual(h["ipv6"], ["2001:db8::20"])

    def test_host_line_without_asset_id(self):
        h = hexa.parse_host_line(
            "Host: Hostname: web03, IPv4: 203.0.113.30, First Seen: a, Last Seen: b"
        )
        self.assertEqual(h["asset_id"], "")
        row = {"asset_id": h["asset_id"], "asset": h["asset"], "ip": hexa.choose_ip(h["ips"])}
        self.assertEqual(hexa.asset_key(row), "web03|203.0.113.30")

    def test_fqdn_only_when_hostname_is_fqdn(self):
        def fqdn(name):
            return hexa.parse_host_line("Hostname: %s, IPv4: 192.0.2.1" % name)["fqdn"]

        self.assertEqual(fqdn("app01.example.test"), "app01.example.test")
        self.assertEqual(fqdn("app01"), "")
        self.assertEqual(fqdn("db.localdomain"), "")
        self.assertEqual(fqdn("192.0.2.1"), "")

    def test_choose_ip_all_excluded_returns_first(self):
        self.assertEqual(hexa.choose_ip(["169.254.1.1", "127.0.0.1", "192.168.122.1"]), "169.254.1.1")
        self.assertEqual(hexa.choose_ip(["172.17.0.1", "203.0.113.4"]), "203.0.113.4")
        self.assertEqual(hexa.choose_ip([]), "")


class OutputsTests(unittest.TestCase):
    def test_split_outputs_keeps_truncated_marker(self):
        blocks = hexa.split_outputs(read("outputs-page.txt"))
        self.assertEqual(len(blocks), 3)
        self.assertEqual([len(hosts) for hosts, _ in blocks], [2, 1, 1])
        self.assertFalse(hexa.is_truncated(blocks[0][1]))
        self.assertTrue(hexa.is_truncated(blocks[1][1]))
        self.assertTrue(blocks[1][1].rstrip().endswith(hexa.TRUNCATED))
        self.assertIn("  Nested indented line", blocks[0][1])
        self.assertNotIn("more outputs", blocks[2][1])
        self.assertEqual(blocks[2][0][0]["asset_id"], "")

    def test_more_outputs_marker(self):
        self.assertTrue(hexa.has_more_outputs(read("outputs-page.txt")))
        self.assertFalse(hexa.has_more_outputs("Output 1:\nPlugin Output:\nx\n"))


class PluginSearchTests(unittest.TestCase):
    def test_plugin_search_parses_every_hit_once_per_sensor(self):
        hits = hexa.parse_plugin_search(read("plugin-search.txt"))
        self.assertEqual(len(hits), 3)
        self.assertEqual([h["sensor"] for h in hits], ["nessus", "nessus_agent", "tenable_was"])
        self.assertEqual(
            [hexa.source_for_sensor(h["sensor"]) for h in hits], ["VM", "VM", "WAS"]
        )
        self.assertEqual(hits[0]["published"], "2026-03-14")
        self.assertEqual(hits[0]["plugin_id"], "900001")
        self.assertEqual(hits[0]["name"], "Example Product Detection")
        self.assertEqual(hits[0]["family"], "Misc.")
        self.assertEqual(hits[1]["scan_type"], "local")
        # The parser is not the deduper: a repeated page yields one entry per hit (6 here).
        # collect.merge_plugins dedupes by (plugin_id, sensor); its test covers that.
        again = hexa.parse_plugin_search(read("plugin-search.txt") + read("plugin-search.txt"))
        self.assertEqual(len(again), 6)
        self.assertEqual([(h["plugin_id"], h["sensor"]) for h in again],
                         [(h["plugin_id"], h["sensor"]) for h in hits] * 2)

    def test_supported_sensors_only_as_fallback(self):
        hits = hexa.parse_plugin_search(
            "Plugin 1: X\n  Family: F\n  Supported Sensors: nessus_agent\n  Published: 01/02/2026\n"
        )
        self.assertEqual(hits[0]["sensor"], "nessus_agent")

    def test_source_for_sensor(self):
        self.assertEqual(hexa.source_for_sensor("continuous_assessment"), "VM")
        self.assertEqual(hexa.source_for_sensor("consec"), "Cloud")
        self.assertEqual(hexa.source_for_sensor("Cloud_Scan"), "Cloud")
        self.assertEqual(hexa.source_for_sensor("something_else"), "VM")

    def test_auth_ids(self):
        self.assertIn("141118", hexa.AUTH_PLUGIN_IDS)
        self.assertIn("26917", hexa.AUTH_PLUGIN_IDS)
        self.assertEqual(len(hexa.AUTH_PLUGIN_IDS), 16)


class IdentityTests(unittest.TestCase):
    def test_asset_key_and_identity(self):
        self.assertEqual(hexa.asset_key({"asset_id": "A", "asset": "x", "ip": "1"}), "A")
        self.assertEqual(hexa.asset_key({"asset": "Web", "ip": "192.0.2.1"}), "web|192.0.2.1")
        self.assertEqual(hexa.asset_key({"fqdn": "A.example.test"}), "a.example.test|")
        self.assertEqual(hexa.asset_key({"url": "https://a.example.test/"}), "https://a.example.test/")
        self.assertTrue(hexa.has_identity({"ip": "192.0.2.1"}))
        self.assertFalse(hexa.has_identity({"url": "https://a.example.test/"}))


class FindingsTests(unittest.TestCase):
    def test_parse_findings_keeps_state_and_identity(self):
        found, meta = hexa.parse_findings(read("findings-cve.txt"))
        self.assertEqual(len(found), 3)
        self.assertEqual(meta["total"], 3)
        self.assertFalse(meta["more"])
        first = found[0]
        self.assertEqual(first["finding_id"], "00000000-0000-4000-8000-00000000a001")
        self.assertEqual(first["name"], "Example Product Remote Code Execution")
        self.assertEqual(first["asset_id"], "00000000-0000-4000-8000-000000000001")
        self.assertEqual(first["state"], "ACTIVE")
        self.assertEqual(first["severity"], "CRITICAL")
        # The tool prints no CVE list, plugin ID or source; the parser never invents them.
        self.assertEqual((first["cves"], first["plugin_id"], first["source"]), ([], "", ""))
        self.assertEqual([f["state"] for f in found], ["ACTIVE", "RESURFACED", "FIXED"])

    def test_page_meta_says_more_when_short_of_total(self):
        text = "Found 2 findings (total: 9, offset: 0, limit: 200):\n"
        self.assertTrue(hexa.parse_findings(text)[1]["more"])

    def test_result_envelope_is_unwrapped(self):
        wrapped = '{"result": "Found 1 findings (total: 1, offset: 0, limit: 200):\\n\\n' \
                  '- ID: 00000000-0000-4000-8000-00000000c001\\n  Name: X\\n  Asset ID: ' \
                  '00000000-0000-4000-8000-000000000001 | State: ACTIVE | Severity: INFO"}'
        found, meta = hexa.parse_findings(wrapped)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["name"], "X")
        self.assertEqual(meta["total"], 1)


class AssetSearchTests(unittest.TestCase):
    def test_parse_asset_search_scores(self):
        assets, meta = hexa.parse_asset_search(read("asset-search.txt"))
        self.assertEqual(len(assets), 3)
        self.assertEqual((assets[0]["aes"], assets[0]["acr"]), (836, 7))
        self.assertEqual((assets[2]["aes"], assets[2]["acr"]), (None, None))
        self.assertEqual(assets[0]["name"], "app01.example.test")
        self.assertEqual(meta["kind"], "assets")


class AssetInfoTests(unittest.TestCase):
    def test_parse_asset_info_fields(self):
        info = hexa.parse_asset_info(read("asset-info.txt"))
        self.assertEqual(len(info), 3)
        app = info["00000000-0000-4000-8000-000000000001"]
        self.assertEqual(app["name"], "app01.example.test")
        self.assertEqual(app["ips"], ["192.0.2.10", "192.168.122.1"])
        self.assertEqual(app["fqdn"], "app01.example.test")  # N/A label, FQDN hostname
        self.assertEqual(app["os"], "Example Linux 9.5")
        self.assertEqual(app["last_seen"], "2026-12-01T08:30:00.000Z")
        self.assertIsNone(app["agent"])

    def test_last_seen_is_scan_information_not_authenticated(self):
        db = hexa.parse_asset_info(read("asset-info.txt"))["00000000-0000-4000-8000-000000000002"]
        self.assertEqual(db["last_seen"], "2026-11-30T21:45:00.000Z")
        self.assertEqual(db["fqdn"], "db01.example.test")  # an explicit FQDN wins
        self.assertEqual(db["os"], "")
        self.assertTrue(db["agent"])

    def test_missing_addresses_and_agent_unknown(self):
        web = hexa.parse_asset_info(read("asset-info.txt"))["00000000-0000-4000-8000-000000000003"]
        self.assertEqual(web["ips"], [])
        self.assertEqual(web["fqdn"], "")
        self.assertIsNone(web["agent"])


class LimitedMarkerTests(unittest.TestCase):
    def test_split_outputs_strips_limited_marker_and_keeps_truncated(self):
        blocks = hexa.split_outputs(read("outputs-limited.txt"))
        self.assertEqual(len(blocks), 2)
        self.assertTrue(hexa.is_truncated(blocks[1][1]))
        self.assertTrue(blocks[1][1].rstrip().endswith(hexa.TRUNCATED))
        self.assertNotIn("limited to the first", blocks[1][1])
        self.assertTrue(hexa.has_more_outputs(read("outputs-limited.txt")))
        self.assertTrue(hexa.has_limited_findings(read("outputs-limited.txt")))
        self.assertFalse(hexa.has_limited_findings("Output 1:\nPlugin Output:\nx\n"))


class VersionFilenameTests(unittest.TestCase):
    def test_version_from_jar_filename(self):
        self.assertEqual(hexa.version_from_filename("/x/log4j-core-2.25.3.jar"), "2.25.3")
        self.assertEqual(hexa.version_from_filename(r"C:\Program Files\a\log4j-1.2.17.jar"),
                         "1.2.17")
        self.assertEqual(hexa.version_from_filename("log4j-core-2.25.3-sources.jar"), "2.25.3")

    def test_version_from_filename_refuses_other_paths(self):
        self.assertEqual(hexa.version_from_filename("/opt/app/binary"), "")
        self.assertEqual(hexa.version_from_filename("/opt/app-2/readme.txt"), "")
        self.assertEqual(hexa.version_from_filename("log4j-core-2.jar"), "")

    def test_only_the_named_artifact_lends_a_version(self):
        self.assertEqual(hexa.version_from_filename("log4j-core-2.25.3.jar",
                                                    name_terms=("log4j",)), "2.25.3")
        self.assertEqual(hexa.version_from_filename("spring-security-core-6.3.3.jar",
                                                    name_terms=("log4j",)), "")
        self.assertEqual(hexa.version_from_filename("xml-apis-1.4.01.jar",
                                                    name_terms=("log4j",)), "")


class FindingAppliesTests(unittest.TestCase):
    LINES = {"CVE-2021-4104": ("1",)}

    def test_line_specific_cve_does_not_mark_another_line(self):
        row = {"cves": ["CVE-2021-4104"]}
        self.assertFalse(hexa.finding_applies(row, "2.25.3", self.LINES))
        self.assertTrue(hexa.finding_applies(row, "1.2.17", self.LINES))

    def test_unknown_never_excludes_a_finding(self):
        self.assertTrue(hexa.finding_applies({"cves": ["CVE-2021-4104"]}, "", self.LINES))
        self.assertTrue(hexa.finding_applies({"cves": ["CVE-2021-44228"]}, "2.25.3", self.LINES))
        self.assertTrue(hexa.finding_applies({"cves": []}, "2.25.3", self.LINES))
        self.assertTrue(hexa.finding_applies({"cves": ["CVE-2021-4104", "CVE-2021-44228"]},
                                             "2.25.3", self.LINES))
        self.assertTrue(hexa.finding_applies({"cves": ["CVE-2021-4104"]}, "2.25.3", None))


class UnpatchedFlagTests(unittest.TestCase):
    def test_redacted_line_gives_a_boolean(self):
        self.assertTrue(hexa.unpatched_flag("Scan for Unpatched Vulnerabilities : yes"))
        self.assertFalse(hexa.unpatched_flag("Scan for Unpatched Vulnerabilities : no"))
        self.assertIsNone(hexa.unpatched_flag(""))
        self.assertIsNone(hexa.unpatched_flag("Scan name : X"))


if __name__ == "__main__":
    unittest.main()

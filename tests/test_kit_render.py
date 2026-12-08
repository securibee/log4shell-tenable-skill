import contextlib
import csv
import io
import json
import shutil
import socket
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from exposure_kit import plan, render
from exposure_kit.schema import load_schema, validate
from tests import toy_rules

RUN = Path(__file__).parent / "fixtures" / "run"
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
SENTINEL = "SENTINEL-AUTH-OUTPUT-7f3a"
OUTPUTS = ("exposure-plan.json", "report.csv", "report.html", "handoffs/auth-followup.txt")


class RenderCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.run_dir = self.root / "2026-12-03-1200"
        shutil.copytree(RUN, self.run_dir)

    def render(self, **kw):
        kw.setdefault("pdf", False)
        kw.setdefault("now", NOW)
        with contextlib.redirect_stderr(io.StringIO()):
            return render.render(self.run_dir, toy_rules, **kw)

    def main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(render, "find_chrome", return_value=None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = render.main(toy_rules, argv)
        return code, out.getvalue(), err.getvalue()

    def edit_assets(self, fn):
        path = self.run_dir / "assets.json"
        assets = json.loads(path.read_text(encoding="utf-8"))
        fn(assets)
        path.write_text(json.dumps(assets), encoding="utf-8")

    def append_findings(self, *rows):
        with (self.run_dir / "findings.jsonl").open("a", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")

    def csv_rows(self):
        with open(self.run_dir / "report.csv", newline="", encoding="utf-8-sig") as fh:
            return list(csv.DictReader(fh))


class RenderTests(RenderCase):
    def test_render_writes_all_files_offline(self):
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network used")):
            p, files = self.render()
        self.assertEqual(sorted(files), sorted(self.run_dir / f for f in OUTPUTS))
        for f in files:
            self.assertTrue(f.is_file(), f)
        self.assertFalse((self.run_dir / "report.pdf").exists())
        self.assertEqual(validate(p, load_schema()), [])
        self.assertEqual(json.loads((self.run_dir / "exposure-plan.json").read_text("utf-8")), p)
        doc = (self.run_dir / "report.html").read_text(encoding="utf-8")
        self.assertNotRegex(doc, r'(src|href)="https?://[^"]*\.(css|js|woff2?|png|svg)"')
        self.assertIn("data:font/woff2;base64,", doc)
        self.assertIn("<th>Component</th>", doc)
        self.assertIn("Demo exposure report", doc)
        self.assertIn("CVE-2099-0001", doc)
        self.assertNotRegex(doc, r"\$\{?[a-z_]+")

    def test_auth_followup_matches_plan_handoff(self):
        p, _ = self.render()
        self.assertEqual([h["target"] for h in p["handoffs"]], ["auth-failure-analyzer"])
        text = (self.run_dir / "handoffs" / "auth-followup.txt").read_text(encoding="utf-8")
        self.assertTrue(text.startswith(plan.AUTH_URL))
        self.assertIn("a3", text)

    def test_no_auth_handoff_file_without_failed_credentials(self):
        (self.run_dir / "handoffs").mkdir()
        (self.run_dir / "handoffs" / "auth-followup.txt").write_text("stale", encoding="utf-8")
        self.edit_assets(lambda a: a["a3"].update(auth_plugins=[141118]))
        p, files = self.render()
        self.assertEqual(p["handoffs"], [])
        self.assertNotIn(self.run_dir / "handoffs" / "auth-followup.txt", files)
        self.assertFalse((self.run_dir / "handoffs" / "auth-followup.txt").exists())

    def test_rerender_reproduces_plan(self):
        self.render()
        first = (self.run_dir / "exposure-plan.json").read_bytes()
        first_html = (self.run_dir / "report.html").read_bytes()
        self.render()
        self.assertEqual((self.run_dir / "exposure-plan.json").read_bytes(), first)
        self.assertEqual((self.run_dir / "report.html").read_bytes(), first_html)

    def test_csv_one_row_per_install_with_component(self):
        p, _ = self.render()
        rows = self.csv_rows()
        entries = p["items"] + p["verify_first"]
        self.assertEqual(len(rows), sum(len(e["installs"]) for e in entries))
        self.assertEqual(render.CSV_COLUMNS.index("component"),
                         render.CSV_COLUMNS.index("url") + 1)
        self.assertEqual({r["component"] for r in rows}, {"demo"})
        a5 = [r for r in rows if r["key"] == "a5"]
        self.assertEqual(sorted(r["version"] for r in a5), ["2.3.0", "2.5.0"])
        self.assertEqual({r["verdict"] for r in a5}, {"vulnerable", "patched"})
        a1 = next(r for r in rows if r["key"] == "a1")
        self.assertEqual((a1["rank"], a1["bucket"], a1["owner"]), ("1", "FIRST", "web-team"))
        self.assertEqual(a1["evidence_reference"], "900001")
        # The fake ID is carried as the plugin, not just as an arbitrary reference string.
        self.assertEqual(a1["source_plugin"], "900001")
        self.assertEqual(a1["plugins_should_stop"], "900001")
        self.assertEqual(a1["evidence_url"], "https://www.tenable.com/plugins/nessus/900001")
        self.assertEqual(a1["serves_requests"], "true")

    def test_csv_formula_cells_neutralised(self):
        self.edit_assets(lambda a: a["a1"].update(name='=HYPERLINK("x","y")'))
        self.render()
        a1 = next(r for r in self.csv_rows() if r["key"] == "a1")
        self.assertEqual(a1["hostname"], "'=HYPERLINK(\"x\",\"y\")")
        for value, want in (("=1", "'=1"), ("+1", "'+1"), ("-1", "'-1"), ("@x", "'@x"),
                            ("\tx", "'\tx"), ("\rx", "'\rx"), ("a=1", "a=1"),
                            (True, "true"), (None, ""), (["a", "b"], "a | b")):
            self.assertEqual(render.csv_cell(value), want, value)

    def test_html_escapes_values(self):
        self.edit_assets(lambda a: a["a1"].update(name="<script>alert(1)</script>"))
        self.render()
        doc = (self.run_dir / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)", doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)

    def test_html_lists_each_component_with_exploitation(self):
        p, _ = self.render()
        doc = (self.run_dir / "report.html").read_text(encoding="utf-8")
        self.assertIn("Demo Server", doc)
        self.assertIn("as of 2026-12-02", doc)
        self.assertIn("Block /admin at the reverse proxy.", doc)

    def test_install_tile_counts_listed_hosts_only(self):
        # M9: patched-only assets are counted in coverage but not listed, so the tile says
        # what it counts and the banner does not claim no installs exist.
        rows = [json.loads(line) for line in (RUN / "findings.jsonl").read_text("utf-8")
                .splitlines() if line.strip()]
        (self.run_dir / "findings.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows if r["asset_id"] == "a3"), "utf-8")
        self.render()
        doc = (self.run_dir / "report.html").read_text(encoding="utf-8")
        self.assertIn("Installs in listed hosts", doc)
        banner = doc.split('<section class="banner"', 1)[1].split("</section>", 1)[0]
        self.assertIn("every install found was judged patched or not affected", banner)
        self.assertNotIn("No installs were found in this run.", banner)

    def test_find_chrome_finds_macos_chromium(self):
        chromium = "/Applications/Chromium.app/Contents/MacOS/Chromium"
        self.assertIn(chromium, render.CHROME_PATHS)
        with mock.patch.object(render, "CHROME_PATHS", (str(self.root / "fake-chromium"),)), \
                mock.patch.object(Path, "exists", return_value=True):
            self.assertEqual(render.find_chrome(), str(self.root / "fake-chromium"))

    def test_pdf_skipped_with_warn_when_no_chrome(self):
        (self.run_dir / "report.pdf").write_bytes(b"old")
        err = io.StringIO()
        with mock.patch.object(render, "find_chrome", return_value=None), \
                contextlib.redirect_stderr(err):
            _, files = render.render(self.run_dir, toy_rules, now=NOW)
        self.assertIn("WARN: no Chrome/Chromium found; PDF skipped", err.getvalue())
        self.assertNotIn(self.run_dir / "report.pdf", files)
        self.assertFalse((self.run_dir / "report.pdf").exists())

    def test_pdf_written_by_chrome(self):
        fake = self.root / "fake-chrome"
        fake.write_text('#!/bin/sh\nfor a in "$@"; do case "$a" in --print-to-pdf=*) '
                        'printf "%%PDF" > "${a#--print-to-pdf=}";; esac; done\n',
                        encoding="utf-8")
        fake.chmod(0o755)
        with mock.patch.object(render, "find_chrome", return_value=str(fake)):
            _, files = self.render(pdf=True)
        self.assertIn(self.run_dir / "report.pdf", files)
        self.assertEqual(list(self.run_dir.glob(".chrome-*")), [])

    def test_pdf_chrome_failure_warns(self):
        err = io.StringIO()
        with mock.patch.object(render, "find_chrome", return_value=str(self.root / "missing")), \
                contextlib.redirect_stderr(err):
            _, files = render.render(self.run_dir, toy_rules, now=NOW)
        self.assertIn("WARN: Chrome could not print the PDF", err.getvalue())
        self.assertNotIn(self.run_dir / "report.pdf", files)

    def test_no_auth_output_in_any_file(self):
        row = {"asset_id": "a3", "asset": "app3.example.test", "ip": "198.51.100.13",
               "fqdn": "app3.example.test", "url": "", "source": "VM", "plugin_name": "",
               "cves": [], "state": "", "version": "", "port": "",
               "last_seen": "2026-12-01T08:30:00.000Z"}
        self.append_findings(
            dict(row, plugin_id="104410", role="context", output="login " + SENTINEL),
            dict(row, plugin_id="19506", role="context",
                 output="Scan for Unpatched Vulnerabilities : no\nCredentialed user: " + SENTINEL))
        _, files = self.render()
        written = [p for p in self.run_dir.rglob("*")
                   if p.is_file() and p.name not in ("findings.jsonl",)]
        self.assertTrue(set(files) <= set(written))
        for p in written:
            self.assertNotIn(SENTINEL, p.read_text(encoding="utf-8", errors="replace"), p)


class MainTests(RenderCase):
    def test_last_line_is_plan_path(self):
        code, out, _ = self.main([str(self.run_dir)])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        plan_path = (self.run_dir / "exposure-plan.json").resolve()
        self.assertEqual(lines[-1], "PLAN=" + str(plan_path))
        self.assertEqual(validate(json.loads(plan_path.read_text("utf-8")), load_schema()), [])
        self.assertEqual(lines[0], "items=3 verify_first=1 assets=5")
        for b in ("FIRST", "NEXT", "SOON", "VERIFY"):
            self.assertTrue(any(l.startswith("  %s: " % b) for l in lines), b)
        self.assertIn(str(self.run_dir / "report.html"), lines)

    def test_main_warns_on_rules_errors_and_missing_faq(self):
        (self.run_dir / "faq.json").unlink()
        self.append_findings({"asset_id": "a7", "asset": "app7.example.test",
                              "ip": "198.51.100.17", "fqdn": "", "url": "", "source": "VM",
                              "plugin_id": "900001", "plugin_name": "", "cves": [],
                              "role": "detection", "state": "",
                              "output": "Path : /opt/demo\nVersion : boom", "version": "",
                              "port": "", "last_seen": ""})
        code, out, _ = self.main([str(self.run_dir)])
        self.assertEqual(code, 0)
        self.assertIn("WARN: rules_errors=1", out)
        self.assertIn("WARN: faq.json not read", out)
        self.assertTrue(out.splitlines()[-1].startswith("PLAN="))

    def test_main_uses_remembered_owner_file(self):
        owners = self.root / "owners.csv"
        owners.write_text("asset_id,owner\na5,Payments\n", encoding="utf-8")
        (self.root / "config.json").write_text(json.dumps({"owner_file": str(owners)}),
                                               encoding="utf-8")
        code, _, _ = self.main([str(self.run_dir)])
        self.assertEqual(code, 0)
        p = json.loads((self.run_dir / "exposure-plan.json").read_text("utf-8"))
        a5 = next(e for e in p["items"] if e["key"] == "a5")
        self.assertEqual((a5["owner"], a5["owner_source"]), ("Payments", "owner-file"))

    def test_main_reports_missing_owner_file(self):
        code, out, err = self.main([str(self.run_dir), "--owners", str(self.root / "nope.csv")])
        self.assertEqual(code, 1)
        self.assertNotIn("PLAN=", out)
        self.assertIn("render.py:", err)

    def test_main_fails_when_handoff_file_missing(self):
        extra = [{"target": "other-skill", "reason": "test", "file": "handoffs/other.txt",
                  "asset_ids": ["a1"]}]
        with mock.patch.object(plan, "handoffs", return_value=extra):
            code, out, err = self.main([str(self.run_dir)])
        self.assertEqual(code, 1)
        self.assertIn("handoffs/other.txt", err)
        self.assertNotIn("PLAN=", out)


if __name__ == "__main__":
    unittest.main()

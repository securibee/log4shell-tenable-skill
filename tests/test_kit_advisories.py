"""Offline vendor advisory lookup (exposure_kit.advisories), on captured feeds.

The fixtures are real OSV, Red Hat CSAF VEX and Alpine secdb records for a PHP advisory,
so the tests pass MODULES (the AppStream module the packages are built in) explicitly.
"""
import ast
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from exposure_kit.advisories import Advisories, Distro, FixRecord, distro_for, stream_of

FIXTURES = Path(__file__).parent / "fixtures" / "advisories"
CVE = "CVE-2026-109618"
MODULES = ("php",)
MODULE_PKG = "php-cli-8.0.30-1.module+el8.8.0+21196+6feda386.x86_64"
PKG = "php-cli-8.0.30-3.el9_6.x86_64"
RHEL9 = Distro("rhel", "9", None)
RHEL8 = Distro("rhel", "8", None)
JAMMY = Distro("ubuntu", "22.04", "Ubuntu:22.04:LTS")
ALPINE = Distro("alpine", "3.22", "Alpine:v3.22")
ALMA8 = Distro("alma", "8", "AlmaLinux:8")
ALMA9 = Distro("alma", "9", "AlmaLinux:9")


def run_dir(edit_index=None) -> Path:
    """A temp run folder holding the fixture feeds under advisories/."""
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree(FIXTURES, tmp / "advisories")
    if edit_index:
        path = tmp / "advisories" / "index.json"
        index = json.loads(path.read_text())
        edit_index(index)
        path.write_text(json.dumps(index))
    return tmp


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = run_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.adv = Advisories.load(self.dir, MODULES)


class RedHat(Base):
    def test_redhat_same_channel(self):
        recs = self.adv.lookup(RHEL9, "php-cli-8.0.30-3.el9_6.x86_64", "base", CVE)
        self.assertEqual(recs, [FixRecord(
            "redhat", CVE, "RHSA-2026:88720",
            "https://access.redhat.com/errata/RHSA-2026:88720",
            "2026-10-27T15:26:16+00:00", "fixed", "8.0.30-3.el9_6.2", "php-cli")])

    def test_redhat_other_channel_flagged(self):
        recs = self.adv.lookup(RHEL9, "php-cli-8.0.30-5.el9_7.x86_64", "base", CVE)
        self.assertEqual(len(recs), 1)
        # I8: a fix for a sibling minor release is not "fixed" for this host, and it names
        # the channel it belongs to, so a judge cannot read it as patched by accident.
        self.assertEqual(recs[0].status, "fixed-other-channel")
        self.assertEqual(recs[0].channel, "el9_6")
        self.assertEqual(recs[0].fixed_version, "8.0.30-3.el9_6.2")  # lowest for RHEL 9
        self.assertTrue(recs[0].advisory_id.endswith("(other channel)"))
        self.assertEqual(recs[0].advisory_id, "RHSA-2026:88720 (other channel)")

    def test_redhat_same_channel_has_no_channel_field(self):
        recs = self.adv.lookup(RHEL9, "php-cli-8.0.30-3.el9_6.x86_64", "base", CVE)
        self.assertEqual((recs[0].status, recs[0].channel), ("fixed", ""))

    def test_redhat_module_stream_absent(self):
        pkg = "php-cli-8.0.30-1.module+el8.10.0+20000+abcdef12.x86_64"
        self.assertEqual(self.adv.lookup(RHEL8, pkg, "8.0", CVE), [])

    def test_redhat_module_stream_match(self):
        pkg = "php-cli-8.2.30-1.module+el8.10.0+22000+0badc0de.x86_64"
        recs = self.adv.lookup(RHEL8, pkg, "8.2", CVE)
        self.assertEqual([(r.fixed_version, r.advisory_id, r.status) for r in recs],
                         [("8.2.35-1.module+el8.10.0+25110+f67151d2", "RHSA-2026:87073", "fixed")])

    def test_redhat_e4s_channel_by_dist_tag(self):
        # E4S CPEs ("rhel_e4s:8.8") carry a digit in the product name.
        pkg = "php-cli-7.4.30-1.module+el8.%s.0+21000+0badc0de.x86_64"
        old = self.adv.lookup(RHEL8, pkg % "8", "7.4", CVE)
        new = self.adv.lookup(RHEL8, pkg % "10", "7.4", CVE)
        self.assertEqual([(r.fixed_version, r.advisory_id) for r in old],
                         [("7.4.33-1.module+el8.8.0+25148+55cf9df9.2", "RHSA-2026:88532")])
        self.assertEqual([(r.fixed_version, r.advisory_id) for r in new],
                         [("7.4.33-8.module+el8.10.0+25117+30337cca", "RHSA-2026:87080")])

    def test_redhat_never_collapses_component_names(self):
        # php-fpm has no entry of its own: fall back to the exact "php" source
        # component, never to php-pecl-apcu (5.1.23) which shares the prefix.
        pkg = "php-fpm-8.2.30-1.module+el8.10.0+22000+0badc0de.x86_64"
        recs = self.adv.lookup(RHEL8, pkg, "8.2", CVE)
        self.assertEqual([(r.package, r.fixed_version) for r in recs],
                         [("php", "8.2.35-1.module+el8.10.0+25110+f67151d2")])

    def test_redhat_not_affected_rhel7(self):
        recs = self.adv.lookup(Distro("rhel", "7", None),
                               "php-cli-5.4.16-48.el7.x86_64", "base", CVE)
        self.assertEqual([(r.status, r.fixed_version) for r in recs], [("not-affected", "")])

    def test_redhat_out_of_support_and_no_fix(self):
        rhel6 = self.adv.lookup(Distro("rhel", "6", None),
                                "php-cli-5.3.3-50.el6_10.x86_64", "base", CVE)
        self.assertEqual([r.status for r in rhel6], ["out-of-support"])
        pkg = "php-cli-8.4.10-1.module+el9.7.0+23000+0ddba11e.x86_64"
        rhel9 = self.adv.lookup(RHEL9, pkg, "8.4", CVE)
        self.assertEqual([r.status for r in rhel9], ["affected-no-fix"])

    def test_redhat_other_cve_absent(self):
        self.assertEqual(self.adv.lookup(
            RHEL9, "php-cli-8.0.30-3.el9_6.x86_64", "base", "CVE-2026-109619"), [])

    def test_redhat_not_used_for_other_vendors(self):
        pkg = "php-cli-8.0.30-3.el9_6.x86_64"
        for family in ("oracle", "centos", "amazon", "fedora"):
            self.assertEqual(self.adv.lookup(Distro(family, "9", None), pkg, "base", CVE), [])


class Osv(Base):
    def test_osv_ubuntu(self):
        recs = self.adv.lookup(JAMMY, "php8.1-cli 8.1.2-1ubuntu2.20", "base", CVE)
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertEqual((r.source, r.status, r.fixed_version, r.advisory_id, r.package),
                         ("osv", "fixed", "8.1.2-1ubuntu2.28", "USN-8948-1", "php8.1"))
        self.assertEqual(r.url, "https://ubuntu.com/security/notices/USN-8948-1")

    def test_osv_exact_ecosystem_only(self):
        pkg = "php8.1-cli 8.1.2-1ubuntu2.20"
        pro = Distro("ubuntu", "22.04", "Ubuntu:Pro:22.04:LTS")
        self.assertEqual(self.adv.lookup(pro, pkg, "base", CVE), [])
        self.assertEqual(self.adv.lookup(Distro("ubuntu", "22.10", None), pkg, "base", CVE), [])

    def test_osv_alma_module_cve_in_related(self):
        pkg = "php-cli-8.2.30-1.module_el8.10.0+4000+aaaa1111.x86_64"
        recs = self.adv.lookup(ALMA8, pkg, stream_of(pkg, MODULES), "CVE-2026-109619")
        self.assertEqual([(r.advisory_id, r.fixed_version, r.package) for r in recs],
                         [("ALSA-2026:87073", "8.2.35-1.module_el8.10.0+4323+fc907035", "php-cli")])
        self.assertEqual(self.adv.lookup(ALMA8, pkg, "7.4", "CVE-2026-109619"), [])
        self.assertEqual(self.adv.lookup(ALMA8, pkg, "base", "CVE-2026-109619"), [])

    def test_osv_alma9_module_install_never_gets_base_fix(self):
        # ALSA-2026:88720 fixes only the base php; a php:8.2 module install must
        # not borrow it (8.2.30 > 8.0.30 would read as Patched).
        module = "php-cli-8.2.30-1.module_el9.6.0+100+abcd1234.x86_64"
        self.assertEqual(stream_of(module, MODULES), "8.2")
        self.assertEqual(self.adv.lookup(ALMA9, module, stream_of(module, MODULES), CVE), [])
        self.assertEqual(self.adv.lookup(ALMA9, module, "base", CVE), [])  # stream contradicts package
        base = "php-cli-8.0.30-1.el9_6.x86_64"
        recs = self.adv.lookup(ALMA9, base, stream_of(base, MODULES), CVE)
        self.assertEqual([(r.advisory_id, r.fixed_version, r.status) for r in recs],
                         [("ALSA-2026:88720", "8.0.30-3.el9_6", "fixed")])

    def test_stream_argument_must_match_package(self):
        pkg = "php-cli-8.0.30-3.el9_6.x86_64"
        self.assertEqual(self.adv.lookup(RHEL9, pkg, "8.0", CVE), [])

    def test_osv_not_used_for_rhel(self):
        pkg = "php-cli-8.2.30-1.module+el8.10.0+22000+0badc0de.x86_64"
        recs = self.adv.lookup(RHEL8, pkg, "8.2", "CVE-2026-109619")
        self.assertEqual(recs, [])  # only the Alma record carries -109619


class Alpine(Base):
    def test_alpine_cve_match_ignores_ghsa(self):
        recs = self.adv.lookup(ALPINE, "php83-fpm-8.3.30-r0", "base", "CVE-2026-109619")
        self.assertEqual([(r.source, r.status, r.fixed_version, r.package) for r in recs],
                         [("alpine", "fixed", "8.3.36-r0", "php83")])
        self.assertEqual(self.adv.lookup(ALPINE, "php83-fpm-8.3.30-r0", "base",
                                         "GHSA-0000-0000-0000"), [])

    def test_alpine_release_must_match(self):
        other = Distro("alpine", "3.21", "Alpine:v3.21")
        self.assertEqual(self.adv.lookup(other, "php83-8.3.30-r0", "base", CVE), [])


class Generalised(Base):
    """The module name comes from the caller, never from a built-in package name."""

    def test_module_builds_skipped_without_modules(self):
        d = run_dir()
        try:
            adv = Advisories.load(d)
        finally:
            shutil.rmtree(d)
        pkg = "php-cli-8.2.30-1.module+el8.10.0+22000+0badc0de.x86_64"
        self.assertEqual(adv.lookup(RHEL8, pkg, "8.2", CVE), [])  # no module named: unknown
        self.assertEqual(len(adv.lookup(RHEL9, PKG, "base", CVE)), 1)  # base builds unaffected

    def test_stream_of_named_module_only(self):
        self.assertEqual(stream_of("AlmaLinux 8 : php:8.2 (ALSA-2026:87073)", MODULES), "8.2")
        self.assertEqual(stream_of("AlmaLinux 8 : php:8.2 (ALSA-2026:87073)"), "base")
        self.assertEqual(stream_of("nginx:1.24 x", MODULES), "base")
        self.assertEqual(stream_of("x nginx:1.24", ("nginx",)), "1.24")

    def test_loaded_modules_drive_the_stream(self):
        self.assertEqual(self.adv.modules, MODULES)
        self.assertEqual(self.adv.stream_of(MODULE_PKG), "8.0")
        self.assertEqual(self.adv.stream_of("php:8.2"), "8.2")

    def test_modules_for_components(self):
        from exposure_kit.advisories import modules_for
        comps = [{"id": "a", "package_terms": ["php", "php-cli"]},
                 {"id": "b", "package_terms": ["php", "nginx"]}, {"id": "c"}]
        self.assertEqual(modules_for(comps), ("php", "php-cli", "nginx"))
        self.assertEqual(modules_for([]), ())


class SourceNameFallback(unittest.TestCase):
    """A binary with no record of its own borrows its source package's record only when that
    source name is one of the skill's declared package terms (modules)."""

    def adv(self, modules):
        from exposure_kit.advisories import _Candidate
        mysql = _Candidate(("rhel", "9"), CVE, "mysql", "base", "fixed", "8.0.30-1.el9", "el9",
                           "RHSA-2026:1", "https://access.redhat.com/errata/RHSA-2026:1",
                           "redhat", "2026-10-27T15:26:16+00:00")
        return Advisories([], [mysql], modules)

    def test_unrelated_prefix_never_borrows_a_fix(self):
        pkg = "mysql-connector-java-8.0.33-1.el9.noarch"
        self.assertEqual(self.adv(()).lookup(RHEL9, pkg, "base", CVE), [])
        self.assertEqual(self.adv(("mysql-connector-java",)).lookup(RHEL9, pkg, "base", CVE), [])

    def test_declared_source_name_still_falls_back(self):
        recs = self.adv(("mysql",)).lookup(RHEL9, "mysql-server-8.0.29-1.el9.x86_64", "base", CVE)
        self.assertEqual([(r.package, r.status) for r in recs], [("mysql", "fixed")])

    def test_versioned_source_of_a_declared_term_falls_back(self):
        from exposure_kit.advisories import _Candidate
        rec = _Candidate(("rhel", "9"), CVE, "mysql80", "base", "fixed", "8.0.30-1.el9", "el9",
                         "RHSA-2026:2", "", "redhat", "")
        for modules, want in ((("mysql",), ["mysql80"]), (("mysq",), []), ((), [])):
            with self.subTest(modules=modules):
                recs = Advisories([], [rec], modules).lookup(
                    RHEL9, "mysql80-server-8.0.29-1.el9.x86_64", "base", CVE)
                self.assertEqual([r.package for r in recs], want)

    def test_term_with_letters_after_is_not_declared(self):
        from exposure_kit.advisories import _declared_source
        self.assertTrue(_declared_source("php8.1", ("php",)))
        self.assertTrue(_declared_source("php83", ("php",)))
        self.assertFalse(_declared_source("phpmyadmin", ("php",)))
        self.assertFalse(_declared_source("mysql", ("mysql-connector-java",)))
        self.assertFalse(_declared_source("tomcat", ("tomcat-native",)))

    def test_exact_name_needs_no_declaration(self):
        recs = self.adv(()).lookup(RHEL9, "mysql-8.0.29-1.el9.x86_64", "base", CVE)
        self.assertEqual([r.package for r in recs], ["mysql"])


class Sources(unittest.TestCase):
    def test_failed_source_listed(self):
        def fail_redhat(index):
            for e in index:
                if e["source"] == "redhat":
                    e["status"], e["error"] = "failed", "HTTP 429"
        d = run_dir(fail_redhat)  # the raw file stays on disk
        try:
            adv = Advisories.load(d, MODULES)
            failed = adv.failed_sources()
            self.assertEqual(sorted((f["source"], f["error"]) for f in failed),
                             [("osv", "HTTP 429"), ("redhat", "HTTP 429")])
            self.assertEqual(adv.lookup(RHEL9, "php-cli-8.0.30-3.el9_6.x86_64", "base", CVE), [])
            self.assertEqual(len(adv.lookup(JAMMY, "php8.1-cli 8.1.2-1ubuntu2.20", "base", CVE)), 1)
        finally:
            shutil.rmtree(d)

    def test_sources_lists_every_entry(self):
        d = run_dir()
        try:
            srcs = Advisories.load(d, MODULES).sources()
        finally:
            shutil.rmtree(d)
        self.assertEqual(len(srcs), 6)
        self.assertEqual(set(srcs[0]), {"source", "cve", "url", "fetched_at", "status", "error"})

    def test_unreadable_raw_file_counts_as_failed(self):
        d = run_dir()
        try:
            (d / "advisories" / "alpine-v3.22-community.json").write_text("{not json")
            adv = Advisories.load(d, MODULES)
            self.assertIn("alpine", [f["source"] for f in adv.failed_sources()])
            self.assertEqual(adv.lookup(ALPINE, "php83-8.3.30-r0", "base", CVE), [])
        finally:
            shutil.rmtree(d)

    def test_no_index_is_empty(self):
        d = Path(tempfile.mkdtemp())
        try:
            adv = Advisories.load(d, MODULES)
        finally:
            shutil.rmtree(d)
        self.assertEqual((adv.sources(), adv.failed_sources()), ([], []))
        self.assertEqual(adv.lookup(RHEL9, "php-cli-8.0.30-3.el9_6.x86_64", "base", CVE), [])


    def test_advisories_folder_without_index_is_failed(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "advisories").mkdir()  # the fetch started but never wrote its index
            adv = Advisories.load(d, MODULES)
        finally:
            shutil.rmtree(d)
        self.assertEqual([f["source"] for f in adv.failed_sources()], ["index"])
        self.assertEqual(adv.lookup(RHEL9, PKG, "base", CVE), [])

    def test_index_that_is_not_a_list_is_a_failed_source(self):
        # An object index must not read as "no feeds": that would hide a broken fetch.
        d = run_dir(lambda index: None)
        try:
            (d / "advisories" / "index.json").write_text('{"sources": []}')
            adv = Advisories.load(d, MODULES)
        finally:
            shutil.rmtree(d)
        self.assertEqual([(f["source"], f["status"]) for f in adv.failed_sources()],
                         [("index", "failed")])
        self.assertIn("not a list", adv.failed_sources()[0]["error"])
        self.assertEqual(adv.lookup(RHEL9, PKG, "base", CVE), [])


class DistroFor(unittest.TestCase):
    def test_distro_for(self):
        cases = [
            (("Oracle Linux 8.10", MODULE_PKG), Distro("oracle", "8", None)),
            (("Linux Kernel 5.15 on Ubuntu 22.04", "php8.1-cli 8.1.2-1ubuntu2.20"),
             Distro("ubuntu", "22.04", "Ubuntu:22.04:LTS")),
            (("Ubuntu 20.04", "php7.4-cli 7.4.3-4ubuntu2.29+esm1"),
             Distro("ubuntu", "20.04", "Ubuntu:Pro:20.04:LTS")),
            (("", "php-cli-8.3.36-1.el10_2.x86_64"), Distro("rhel", "10", None)),
            (("Debian GNU/Linux 12", "php8.2-cli 8.2.7-1~deb12u1"),
             Distro("debian", "12", "Debian:12")),
            (("AlmaLinux 8.10", MODULE_PKG), Distro("alma", "8", "AlmaLinux:8")),
            (("Rocky Linux 9.6", PKG), Distro("rocky", "9", "Rocky Linux:9")),
            (("Red Hat Enterprise Linux 9.4", PKG), Distro("rhel", "9", None)),
            (("Amazon Linux 2023", "php8.3-cli-8.3.2-1.amzn2023.x86_64"),
             Distro("amazon", "2023", None)),
            (("Amazon Linux 2", "php-cli-8.2.1-1.amzn2.x86_64"),
             Distro("amazon", "2", None)),
            (("Fedora Linux 41", "php-cli-8.3.2-1.fc41.x86_64"),
             Distro("fedora", "41", None)),
            (("Alpine Linux 3.22.1", "php83 8.3.2-r0"),
             Distro("alpine", "3.22", "Alpine:v3.22")),
            (("SUSE Linux Enterprise Server 15 SP6", "php8-cli-8.2.1-1.1.x86_64"),
             Distro("suse", "15", "SUSE:Linux Enterprise Server 15 SP6")),
            (("SUSE Linux Enterprise Server 15", "php8-cli-8.2.1-1.1.x86_64"),
             Distro("suse", "15", None)),
            (("Gentoo Linux", "dev-lang/php-8.3.1"), None),
            (("", "php8.1-cli 8.1.2-1ubuntu2.20"), None),
            (("", ""), None),
        ]
        for args, want in cases:
            with self.subTest(args=args):
                self.assertEqual(distro_for(*args), want)


class StreamOf(unittest.TestCase):
    def test_stream_of(self):
        self.assertEqual(stream_of("php-cli-8.3.36-1.el9_6.x86_64", MODULES), "base")
        self.assertEqual(stream_of(MODULE_PKG, MODULES), "8.0")
        self.assertEqual(stream_of("php8.1-cli 8.1.2-1ubuntu2.20", MODULES), "base")
        self.assertEqual(stream_of("", MODULES), "base")

    def test_stream_of_alma_module(self):
        # AlmaLinux writes module releases with "_" where RHEL and Rocky use "+".
        self.assertEqual(stream_of("php-cli-8.2.30-1.module_el9.6.0+100+abcd1234.x86_64",
                                   MODULES), "8.2")
        self.assertEqual(stream_of("php-cli-8.2.35-1.module_el8.10.0+4323+fc907035.x86_64",
                                   MODULES), "8.2")


class Encoding(unittest.TestCase):
    def test_every_text_read_and_write_names_utf8(self):
        """Every read_text, write_text and text-mode open in the advisory code names an encoding."""
        root = Path(__file__).parent.parent
        missing = []
        paths = [root / "exposure_kit" / "advisories.py", root / "exposure_kit" / "versions.py",
                 root / "fetch_advisories.py"]  # the fetch script ships only with advisories
        for path in [p for p in paths if p.is_file()]:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call):
                    continue
                name = getattr(node.func, "attr", getattr(node.func, "id", ""))
                mode = next((a.value for a in node.args[1:2] if isinstance(a, ast.Constant)), "r")
                if name in ("read_text", "write_text") or (name == "open" and "b" not in mode):
                    if not any(k.arg == "encoding" for k in node.keywords):
                        missing.append("%s:%d %s" % (path.name, node.lineno, name))
        self.assertEqual(missing, [])


class Offline(unittest.TestCase):
    def test_exposure_kit_never_imports_a_network_module(self):
        """fetch_advisories.py is the only networked script; exposure_kit reads files."""
        net = {"urllib.request", "urllib.error", "http.client", "socket", "ssl", "ftplib"}
        found = []
        for path in sorted((Path(__file__).parent.parent / "exposure_kit").glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module] + ["%s.%s" % (node.module, a.name) for a in node.names]
                found += ["%s: %s" % (path.name, n) for n in names
                          if n in net or n.split(".")[0] in {"socket", "ssl", "http"}]
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()

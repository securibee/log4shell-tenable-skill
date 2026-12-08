import json
import shutil
import tempfile
import unittest
from pathlib import Path

from exposure_kit.owners import Owners, load_owners, owner_for, remembered_owners

OWNERS = Path(__file__).parent / "fixtures" / "owners.csv"


_DIRS = []


def tearDownModule():
    for d in _DIRS:
        shutil.rmtree(d, True)


def write_csv(text: str, encoding="utf-8") -> Path:
    d = Path(tempfile.mkdtemp())
    _DIRS.append(d)
    p = d / "owners.csv"
    p.write_bytes(text.encode(encoding))
    return p


def asset(name="", ips=(), fqdns=(), owner_tag=None):
    a = {"name": name, "ips": list(ips), "fqdns": list(fqdns)}
    if owner_tag is not None:
        a["owner_tag"] = owner_tag
    return a


class OwnerFile(unittest.TestCase):
    def test_identifier_preference(self):
        csv = write_csv("hostname,asset_id,owner\nweb01,,By Name\n,a-rhel9,By Id\n")
        owners = load_owners(csv)
        a = asset("web01", ["192.0.2.10"])
        self.assertEqual(owners.match(a, "a-rhel9"), "By Id")
        self.assertEqual(owners.match(a, "other"), "By Name")
        self.assertIsNone(owners.match(asset("x"), "y"))

    def test_hostname_beats_fqdn_beats_ip(self):
        csv = write_csv("hostname,fqdn,ip,owner\n"
                        ",host.example.test,,By Fqdn\n"
                        ",,192.0.2.5,By Ip\n"
                        "web01,,,By Name\n")
        owners = load_owners(csv)
        both = asset("web01", ["192.0.2.5"], ["host.example.test"])
        self.assertEqual(owners.match(both, "k"), "By Name")
        no_name = asset("", ["192.0.2.5"], ["host.example.test"])
        self.assertEqual(owners.match(no_name, "k"), "By Fqdn")
        ip_only = asset("", ["192.0.2.5"])
        self.assertEqual(owners.match(ip_only, "k"), "By Ip")

    def test_excel_quirks(self):
        csv = write_csv(" Hostname ,OWNER\r\nweb01,Web Platform\r\nWEB01,Someone Else\r\n"
                        "db01,\r\ndb01,DBA Team\r\nweb02,\r\n", "utf-8-sig")
        owners = load_owners(csv)
        self.assertEqual(owners.match(asset("web01"), "k1"), "Web Platform")
        self.assertEqual(owners.match(asset("Web01"), "k1"), "Web Platform")
        self.assertEqual(owners.match(asset("db01"), "k2"), "DBA Team")   # blank ignored
        self.assertIsNone(owners.match(asset("web02"), "k3"))
        self.assertEqual(owners.duplicates, 1)

    def test_ip_and_fqdn(self):
        csv = write_csv("fqdn,ip,owner\nA.example.test,,Team A\n,192.0.2.5,Team B\n")
        owners = load_owners(csv)
        self.assertEqual(owners.match(asset(fqdns=["a.EXAMPLE.test"]), "k"), "Team A")
        self.assertEqual(owners.match(asset(ips=["192.0.2.5"]), "k"), "Team B")

    def test_not_utf8(self):
        csv = write_csv("hostname,owner\nweb01,José García\n", "cp1252")
        with self.assertRaises(ValueError) as cm:
            load_owners(csv)
        self.assertIn("owner file is not UTF-8; save it as CSV UTF-8", str(cm.exception))
        self.assertNotIsInstance(cm.exception, UnicodeDecodeError)

    def test_missing_header(self):
        with self.assertRaises(ValueError) as cm:
            load_owners(write_csv("hostname,team\nweb01,x\n"))
        self.assertIn("owner", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            load_owners(write_csv("owner,team\nx,y\n"))
        self.assertIn("asset_id", str(cm.exception))

    def test_no_owner_file(self):
        owners = load_owners(None)
        self.assertIsInstance(owners, Owners)
        self.assertIsNone(owners.match(asset("web01"), "k"))
        self.assertEqual(owners.duplicates, 0)

    def test_fixture_file(self):
        owners = load_owners(OWNERS)
        self.assertEqual(owners.match(asset("web01"), "k"), "Web Platform")
        self.assertEqual(owners.match(asset("shop.example.test"), "k"), "Payments")
        self.assertEqual(owners.match(asset("win01", ["198.51.100.17"]), "k"),
                         "Windows Server Team")
        self.assertIsNone(owners.match(asset("deb01"), "k"))   # blank owner row is skipped

    def test_file_does_not_merge_ids(self):
        owners = load_owners(write_csv("asset_id,owner\na-rhel9,One\n"))
        self.assertIsNone(owners.match(asset("web01"), "a-trunc"))


class OwnerFor(unittest.TestCase):
    TAG = {"category": "Owner", "value": "platform-team"}

    def test_owner_file_wins_over_tag(self):
        owners = load_owners(write_csv("asset_id,owner\na-ol8,Platform Ops\n"))
        self.assertEqual(owner_for("a-ol8", asset("ol8", owner_tag=self.TAG), owners),
                         ("Platform Ops", "owner-file"))

    def test_tag_fallback(self):
        self.assertEqual(owner_for("a-ol8", asset("ol8", owner_tag=self.TAG), Owners()),
                         ("platform-team", "tag:Owner"))

    def test_tag_category_defaults_to_owner(self):
        tag = {"category": "", "value": " Sam "}
        self.assertEqual(owner_for("k", asset(owner_tag=tag), Owners()), ("Sam", "tag:Owner"))
        tag = {"category": "Team", "value": "Ops"}
        self.assertEqual(owner_for("k", asset(owner_tag=tag), Owners()), ("Ops", "tag:Team"))

    def test_unassigned(self):
        self.assertEqual(owner_for("a-trunc", asset("x"), Owners()), ("", "unassigned"))
        for tag in ({"category": "Owner", "value": " "}, "not-a-dict", None):
            self.assertEqual(owner_for("k", asset(owner_tag=tag), Owners()),
                             ("", "unassigned"))


class RememberedOwners(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)
        self.run = self.base / "run-1"
        self.run.mkdir()

    def config(self, data):
        (self.base / "config.json").write_text(
            data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def test_returns_remembered_path(self):
        self.config({"owner_file": str(OWNERS), "owner_tag_category": None})
        self.assertEqual(remembered_owners(self.run), str(OWNERS))

    def test_accepts_str_run_dir(self):
        self.config({"owner_file": str(OWNERS)})
        self.assertEqual(remembered_owners(str(self.run)), str(OWNERS))

    def test_no_config_is_none(self):
        self.assertIsNone(remembered_owners(self.run))

    def test_null_owner_file_is_none(self):
        self.config({"owner_file": None, "owner_tag_category": None})
        self.assertIsNone(remembered_owners(self.run))

    def test_missing_remembered_file_fails(self):
        self.config({"owner_file": "/nonexistent/owners.csv"})
        with self.assertRaises(ValueError) as cm:
            remembered_owners(self.run)
        self.assertIn("owner file /nonexistent/owners.csv", str(cm.exception))
        self.assertIn("--owners", str(cm.exception))

    def test_unreadable_config_fails(self):
        self.config("{not json")
        with self.assertRaises(ValueError) as cm:
            remembered_owners(self.run)
        self.assertIn("config.json", str(cm.exception))

    def test_non_object_config_fails(self):
        self.config("[1, 2]")
        with self.assertRaises(ValueError) as cm:
            remembered_owners(self.run)
        self.assertIn("config.json", str(cm.exception))


if __name__ == "__main__":
    unittest.main()

"""parse_installs tests, built from real detection-plugin output shapes (redacted).

The plugin text is copied from a test-tenant run minus the host lines, so only the plugin
output remains. Every path and version here is illustrative.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from log4shell import rules  # noqa: E402

NIX = """
Nessus detected 2 installs of Apache Log4j:

  Path                           : /opt/app/lib/log4j-core-2.14.1.jar
  Version                        : 2.14.1
  JMSAppender.class association  : Found
  JdbcAppender.class association : Found
  JndiLookup.class association   : Found
  Method                         : log4j-core file search

  Path                      : /opt/app/lib/zip4j-1.3.3.jar
  Version                   : unknown
  JMSAppender.class association : Not Found
  Method                    : Embedded string inspection
"""

WIN = """
Nessus detected 1 installs of Apache Log4j:

  Path                           : C:\\Program Files\\app\\WEB-INF\\lib\\log4j-1.2.17.jar
  Version                        : 1.2.17
  JMSAppender.class association  : Found
  JdbcAppender.class association : Found
  JndiLookup.class association   : Not Found
  Method                         : log4j-core file search
"""


class ParseTests(unittest.TestCase):
    def test_nix_lists_every_install(self):
        got = rules.parse_installs("156000", NIX)
        self.assertEqual([(i.component, i.version, i.path) for i in got],
                         [("log4j", "2.14.1", "/opt/app/lib/log4j-core-2.14.1.jar"),
                          ("log4j", "unknown", "/opt/app/lib/zip4j-1.3.3.jar")])
        self.assertEqual({i.source_plugin for i in got}, {"156000"})

    def test_windows_path_is_kept_whole(self):
        got = rules.parse_installs("156001", WIN)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].version, "1.2.17")
        self.assertTrue(got[0].path.endswith("log4j-1.2.17.jar"))

    def test_unknown_plugin_and_package_rows(self):
        self.assertEqual(rules.parse_installs("999999", NIX), [])
        self.assertEqual(rules.parse_installs("package", "log4j-core 2.14.1"), [])


if __name__ == "__main__":
    unittest.main()

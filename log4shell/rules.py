"""Log4Shell rules: the only component logic in this skill.

The kit (exposure_kit/) does collection, owners, ranking and rendering. This module tells it
which components to look for and how to judge each install, in the kit's rules contract:

- SKILL_NAME, SKILL_VERSION, REPORT_TITLE, FAQ_URL, SINCE
- COMPONENTS: one dict per component with id, name, cves, detection_plugins,
  context_plugins, package_terms, fixed, mitigations and impact_ceiling. These are defaults:
  faq.json, written at run time, overrides fixed, mitigations and exploitation status.
  A component may also carry faq_url, when this skill reads one Tenable Research FAQ per
  component; without it the kit uses FAQ_URL.
  package_terms does three jobs, deliberately (research section 8): the package finding
  search terms, the AppStream module names, and the vendor source-package names that let a
  binary borrow its source package's advisory record. Keep the short base name in it:
  a declared term also matches a versioned sibling source ("mysql" covers "mysql80",
  "php" covers "php83" and "php8.1"), and the judge then compares versions. It never
  borrows across products: "mysql80-connector-java" is not "mysql" unless declared.
- parse_installs(plugin_id, output) -> list[Install]
- judge(install, asset, evidence) -> Verdict
- exposure(install, asset) -> dict (optional; see the note at the end)

Never return "patched" or "not-affected" without positive evidence: the kit turns a safe
verdict that rests only on absence into "unknown". An unknown input never counts as safe.

The public/internal gate (`python3 lint_public.py` from this repo) reports anything that
must not be published. If it flags a legitimate string - a Java package such as
.internal.x.y that only looks like a hostname - list that exact string, one per line, in a
`.lint-allow` file at the repo root. Never add an entry for something genuinely internal.
"""
from __future__ import annotations

import re

from exposure_kit import hexa
from exposure_kit.model import AssetEvidence, Evidence, Install, Verdict, s  # noqa: F401

SKILL_NAME = "log4shell-tenable"
SKILL_VERSION = "0.1.0"
REPORT_TITLE = "Log4Shell exposure report"
FAQ_URL = "https://www.tenable.com/blog/cve-2021-44228-cve-2021-45046-cve-2021-4104-frequently-asked-questions-about-log4shell"
# The earliest known in-the-wild exploitation date (YYYY-MM-DD), for the compromise note on
# internet-facing hosts; "" when none is known (research section 6).
SINCE = "2021-12-09"

COMPONENTS = [
    {'id': 'log4j',
     'name': 'Apache Log4j 2',
     'cves': ['CVE-2021-44228',
              'CVE-2021-45046',
              'CVE-2021-45105',
              'CVE-2021-44832',
              'CVE-2021-4104'],
     'detection_plugins': ['156000', '156001'],
     'context_plugins': [],
     'package_terms': ['log4j'],
     'fixed': {'2.17': '2.17.1', '2.12': '2.12.4', '2.3': '2.3.2'},
     'mitigations': ['Remove the JndiLookup class from the classpath (zip -q -d '
                     'log4j-core-*.jar org/apache/logging/log4j/core/lookup/JndiLookup.class).',
                     'Set log4j2.formatMsgNoLookups=true on 2.10 and later; Apache calls this '
                     'insufficient on its own.',
                     'Do not enable JMSAppender in Log4j 1.2, and restrict access to its '
                     'configuration file.'],
     'impact_ceiling': {'rce': 'high', 'dos': 'medium'},
     'faq_url': 'https://www.tenable.com/blog/cve-2021-44228-cve-2021-45046-cve-2021-4104-frequently-asked-questions-about-log4shell'},
]


# CVE plugins that point at Log4j. Only used to attribute a finding whose row carries no
# CVE list; a row with cves is attributed by the CVE overlap.
VULNERABLE_PLUGINS = {"156002", "155999", "156057", "156183", "156327", "156103"}

# CVE-2021-4104 is the 1.x JMSAppender flaw; it cannot mark a 2.x install. A CVE not listed
# here still counts: unknown never counts as safe.
CVE_LINES = {"CVE-2021-4104": ("1",)}

COMPONENT = COMPONENTS[0]

_PATH = re.compile(r"^[ \t]*Path[ \t]*:[ \t]*(\S.*?)[ \t]*$", re.M)
_VERSION = re.compile(r"^[ \t]*Version[ \t]*:[ \t]*(\S+)[ \t]*$", re.M)
_NUMBER = re.compile(r"\d+(?:\.\d+)*")


def _ver(text: str) -> tuple:
    """Leading numeric version of a plugin string: '2.14.1' -> (2, 14, 1); 'unknown' -> ()."""
    m = _NUMBER.search(s(text))
    return tuple(int(p) for p in m.group(0).split(".")) if m else ()


def _at_or_above(version: tuple, fixed: tuple) -> bool:
    n = max(len(version), len(fixed))
    return version + (0,) * (n - len(version)) >= fixed + (0,) * (n - len(fixed))


def _line(version: tuple) -> str:
    """The release line this version belongs to, as a `fixed` key."""
    major = version[0] if version else 0
    minor = version[1] if len(version) > 1 else 0
    if major == 2 and minor == 12:
        return "2.12"
    if major == 2 and minor == 3:
        return "2.3"
    return "2.17"


def parse_installs(plugin_id: str, output: str) -> list:
    """Installs found in one detection plugin's raw output.

    Return one Install per install the output lists, with component, version, path, package,
    vendor and managed_by_os where the output gives them. An output that ends with
    "... (truncated)" is flagged by the kit; parse what is there. For a package finding
    (role "package") the kit calls this with plugin_id="package" and output = the finding
    name. Return [] when the output names no install.
    """
    text = output or ""
    if plugin_id == "package":
        # A package finding names a package and often a fixed version, not the installed
        # one; carrying the wrong number would be worse than carrying none.
        return []
    if s(plugin_id) not in {s(p) for p in COMPONENT.get("detection_plugins") or []}:
        return []

    paths = [(m.start(), s(m.group(1))) for m in _PATH.finditer(text)]
    if not paths:
        return []
    bounds = [p[0] for p in paths] + [len(text)]
    found = []
    for i, (_, path) in enumerate(paths):
        v = _VERSION.search(text[bounds[i]:bounds[i + 1]])
        # A truncated output can lose the Version line; the jar name still carries it.
        # Only a log4j archive may lend its version, or an unrelated jar could read patched.
        found.append(Install(component=COMPONENT["id"],
                             version=s(v.group(1)) if v else hexa.version_from_filename(
                                 path, name_terms=("log4j",)),
                             path=path, source_plugin=s(plugin_id)))
    return found


def judge(install: Install, asset: dict, evidence: AssetEvidence) -> Verdict:
    """One verdict for one install, from the shared vocabulary.

    evidence.cve_findings holds the asset's CVE finding rows, evidence.context maps each
    context plugin ID to its outputs on this asset, and evidence.faq is this component's
    COMPONENTS entry with faq.json applied (use evidence.faq["fixed"], not a constant).
    evidence.advisories is None unless the run has vendor feeds (fetch_advisories.py); then
    it is an exposure_kit.advisories.Advisories: lookup(distro, package, stream, cve) gives
    the vendor's records, failed_sources() the feeds that failed. No record, a failed feed
    or None is never evidence of a fix: judge that install without the feed.
    A record's status is "fixed", "fixed-other-channel", "affected-no-fix", "not-affected"
    or "out-of-support". Only "fixed" means this host's own release line is fixed.
    "fixed-other-channel" (RHEL only) is a fix for a different minor release: its `channel`
    names that release's dist tag, and it is not proof this host was fixed unless the host
    is on that channel. Treat it as no vendor fix for this host.
    Return Verdict(code, rule, [Evidence, ...], action=, fix_target=, detail=, confidence=),
    following the conditions table and verdict rules in research section 8.
    """
    fixed = {**(COMPONENT.get("fixed") or {}), **((evidence.faq or {}).get("fixed") or {})}
    version_text = s(install.version)
    version = _ver(version_text)
    finding = _finding(evidence.cve_findings, version_text)
    source = s(install.source_plugin) or "package finding"
    ev = _evidence(source, version_text)

    if not version:
        if finding:
            return Verdict("vulnerable", "finding-only",
                           _evidence(finding.get("plugin_id"), s(finding.get("plugin_name"))),
                           action="Upgrade to a fixed release and confirm the running "
                                  "version; no install version was read.",
                           fix_target=", ".join(sorted(fixed.values())),
                           detail="no install version; an active CVE finding names this host",
                           confidence="low")
        return Verdict("unknown", "no-version", ev,
                       action="Rescan with credentials, or enable the detection plugin, so "
                              "the installed version can be read.",
                       detail="the plugin reported no version for this install")

    if version[0] < 2:
        return Verdict("eol", "eol-line", ev,
                       action="Retire or migrate off Log4j 1.x; Apache will not patch it.",
                       detail="Log4j %s is on the end-of-life 1.x branch" % version_text,
                       confidence="high")

    line = _line(version)
    target_text = s(fixed.get(line))
    target = _ver(target_text)
    if not target:
        return Verdict("unknown", "no-fixed-line", ev,
                       action="Confirm the fixed build for this release line with Apache.",
                       detail="no fixed release known for line %s" % (line or "?"),
                       confidence="low")

    if _at_or_above(version, target):
        if finding:
            return Verdict("conflict", "version-and-finding-disagree",
                           ev + _evidence(finding.get("plugin_id"),
                                          s(finding.get("plugin_name"))),
                           action="Reconcile the reported version with the active CVE "
                                  "finding; rescan with credentials.",
                           detail="the plugin reads Log4j %s but a CVE finding is active"
                                  % version_text, confidence="medium")
        return Verdict("patched", "at-or-above-line-fixed", ev,
                       action="No action; confirm the running process uses the patched build.",
                       fix_target=target_text,
                       detail="Log4j %s is at or above %s" % (version_text, target_text),
                       confidence="high")

    return Verdict("vulnerable", "below-line-fixed", ev,
                   action="Upgrade to %s or later, then restart the service or rebuild the "
                          "image." % target_text, fix_target=target_text,
                   detail="Log4j %s is below %s" % (version_text, target_text),
                   confidence="high")


def _finding(rows: list, version: str = "") -> dict:
    """The first active CVE finding on this asset that belongs to Log4j.

    A finding is skipped when every CVE it names is declared in CVE_LINES to affect another
    release line, so the 1.x-only JMSAppender finding cannot mark a patched 2.x install.
    """
    comp_cves = set(COMPONENT.get("cves") or [])
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        if s(row.get("state")).upper() == "FIXED":
            continue
        if not hexa.finding_applies(row, version, CVE_LINES):
            continue
        if set(row.get("cves") or []) & comp_cves or s(row.get("plugin_id")) in VULNERABLE_PLUGINS:
            return row
    return {}


def _evidence(source: str, observed: str, expected: str = "") -> list:
    return [Evidence("tenable-plugin", s(source) or "Tenable detection plugin",
                     s(source), observed=s(observed), expected=s(expected))]


# Optional: say whether an install is reachable, for ranking.
#
# def exposure(install: Install, asset: dict) -> dict:
#     return {"internet_facing": None, "serves_requests": None}
#
# Each value is True, False or None. None keeps the kit default (internet-facing from a
# WAS finding or a public IP; serves_requests True). Unknown never lowers priority.

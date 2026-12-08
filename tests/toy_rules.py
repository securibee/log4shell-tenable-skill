"""A toy rules module: one made-up component, ``demo``, for the kit's own tests."""
from __future__ import annotations

import re

from exposure_kit.model import Evidence, Install, Verdict, s

SKILL_NAME = "demo-tenable"
SKILL_VERSION = "0.0.1"
REPORT_TITLE = "Demo exposure report"
FAQ_URL = "https://www.example.test/demo-faq"
SINCE = "2099-01-01"

FIXED = "2.4.1"

COMPONENTS = [
    {
        "id": "demo",
        "name": "Demo Server",
        "cves": ["CVE-2099-0001"],
        "detection_plugins": ["900001"],
        "context_plugins": ["900100"],
        "package_terms": ["demo-server"],
        "fixed": {"2": FIXED},
        "mitigations": ["Disable the demo admin endpoint."],
        "impact_ceiling": {"rce": "medium"},
    }
]

# When True, judge returns ``patched`` resting only on absence evidence (an enforce test).
ABSENCE_ONLY = False

_FIELD = re.compile(r"^\s*(Path|Version)\s*:\s*(.*?)\s*$")
_PACKAGE = re.compile(r"demo-server[- ](\d[\w.]*)", re.IGNORECASE)


def parse_installs(plugin_id: str, output: str) -> list:
    """``Path :`` / ``Version :`` blocks; a package finding name gives one install."""
    if plugin_id == "package":
        m = _PACKAGE.search(output or "")
        return [Install("demo", version=m.group(1), package=s(output))] if m else []
    installs, cur = [], None
    for line in (output or "").splitlines():
        m = _FIELD.match(line)
        if not m:
            continue
        if m.group(1) == "Path":
            cur = {"path": m.group(2), "version": ""}
            installs.append(cur)
        elif cur is not None:
            cur["version"] = m.group(2)
    return [Install("demo", version=i["version"], path=i["path"]) for i in installs]


def _parts(version: str) -> tuple:
    return tuple(int(p) for p in re.findall(r"\d+", version))


def _plugin_ev(install: Install, expected: str) -> Evidence:
    pid = install.source_plugin
    return Evidence("tenable-plugin", "Tenable VM", pid,
                    "https://www.tenable.com/plugins/nessus/%s" % pid, install.version, expected)


def judge(install: Install, asset: dict, evidence) -> Verdict:
    version = s(install.version)
    if ABSENCE_ONLY:
        return Verdict("patched", "absence-only",
                       [Evidence("absence", "toy rules", "", observed="nothing found")])
    if version == "boom":
        raise RuntimeError("boom")
    parts = _parts(version)
    if not parts:
        return Verdict("unknown", "no-version",
                       [Evidence("absence", "toy rules", "", observed="no version",
                                 expected="demo version")],
                       detail="demo version unknown")
    if parts[0] < 2:
        return Verdict("eol", "eol", [_plugin_ev(install, ">= 2")],
                       action="Upgrade to a supported demo line", fix_target=FIXED,
                       confidence="high")
    if parts < _parts(FIXED):
        return Verdict("vulnerable", "below-fixed", [_plugin_ev(install, ">= " + FIXED)],
                       action="Upgrade demo to %s" % FIXED, fix_target=FIXED, confidence="high")
    return Verdict("patched", "at-or-above-fixed", [_plugin_ev(install, ">= " + FIXED)],
                   confidence="high")

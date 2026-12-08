from __future__ import annotations

from typing import NamedTuple, Optional

VERDICTS: dict[str, str] = {
    "vulnerable": "Vulnerable",
    "eol": "End of life",
    "no-vendor-fix": "No vendor fix",
    "mitigated": "Mitigated (patch still required)",
    "unknown": "Unknown – verify",
    "likely-patched": "Likely patched",
    "patched": "Patched",
    "not-affected": "Not affected",
    "conflict": "Conflicting evidence",
}

ACTIONABLE = {"vulnerable", "eol", "no-vendor-fix", "mitigated"}
VERIFY_FIRST = {"unknown", "conflict", "likely-patched"}
SAFE = {"patched", "not-affected"}

# Headline order, worst first.
WORST = [
    "eol",
    "no-vendor-fix",
    "vulnerable",
    "mitigated",
    "conflict",
    "unknown",
    "likely-patched",
    "patched",
    "not-affected",
]

CONFIDENCE = ("high", "medium", "low")


class Install(NamedTuple):
    component: str
    version: str = ""
    path: str = ""
    package: str = ""
    vendor: str = ""
    managed_by_os: Optional[bool] = None
    truncated: bool = False
    source_plugin: str = ""
    port: str = ""


class Evidence(NamedTuple):
    # type: tenable-plugin | vendor-feed | upstream-version | credential | absence
    type: str
    source: str
    reference_id: str
    url: str = ""
    observed: str = ""
    expected: str = ""
    fetched_at: str = ""


class Verdict(NamedTuple):
    code: str
    rule: str
    evidence: list
    action: str = ""
    fix_target: str = ""
    detail: str = ""
    confidence: str = "low"


class AssetEvidence(NamedTuple):
    cve_findings: list[dict]
    context: dict[str, list[str]]  # plugin_id -> outputs on this asset
    faq: dict  # this component's merged faq entry
    # exposure_kit.advisories.Advisories when the run folder has advisories/, else None.
    # A missing or failed feed gives no record, and no record is never evidence of a fix.
    advisories: Optional[object] = None


def label(code: str) -> str:
    return VERDICTS[code]


def s(value) -> str:
    """Normalise a value to a stripped string; None becomes ''."""
    if value is None:
        return ""
    return str(value).strip()

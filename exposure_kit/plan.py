"""Rank assessed assets and build the exposure-plan.json 2.0 handoff.

build_plan(results, run, rules, owners, generated_at) turns assess.assess results into the
dict schemas/exposure-plan.schema.json describes: assets that need action in ``items``
(ranked FIRST > NEXT > SOON, one rank sequence across buckets), assets that could not be
verified in ``verify_first``, and counts in ``coverage``. Assets with only patched or
not-affected installs appear in neither list but are still counted.

Ported from the PHP2Shell skill's plan.py and made component-neutral: the PHP command-line
check is replaced by the optional ``rules.exposure(install, asset)`` hook.
"""
from __future__ import annotations

import copy
import ipaddress
import sys
from datetime import date, datetime
from pathlib import Path

from . import hexa
from .assess import component_faq
from .model import ACTIONABLE, VERDICTS, VERIFY_FIRST, WORST, label, s
from .owners import owner_for

SCHEMA_VERSION = "2.0"
AUTH_URL = "https://exchange.tenable.com/skills/auth-failure-analyzer/"
STALE_DAYS = 30
BUCKETS = ("FIRST", "NEXT", "SOON")

# The documentation ranges stand in for public addresses in fixtures and examples.
_PUBLIC_STANDINS = [ipaddress.ip_network(n) for n in
                    ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_CREDENTIAL_STATES = ("credentialed", "not-credentialed", "failed", "not-applicable")
_ACTIVITY = {"critical": 0, "high": 1}
_EVIDENCE_FIELDS = ("type", "source", "reference_id", "url", "observed", "expected",
                    "fetched_at")


def kit_version() -> str:
    """KIT_VERSION beside exposure_kit/ (the kit or skill repo root).

    A missing file is an error, not an empty string: a plan without its kit version cannot
    be traced back to the code that built it."""
    path = Path(__file__).resolve().parent.parent / "KIT_VERSION"
    try:
        return path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        raise ValueError("KIT_VERSION is missing beside exposure_kit/ (%s); a skill repo "
                         "carries it, so this is the wrong working tree" % path) from None


# --- identity ---

def _asset_id(result) -> str:
    """The Tenable asset ID, or "" when the key is a name|ip or URL stand-in."""
    key = result.key
    return "" if "|" in key or key.lower().startswith(("http://", "https://")) else key


def _analyzer_target(result) -> str:
    """What to name in "analyze auth failures on ...": asset ID, else hostname, else IP."""
    a = result.asset
    return _asset_id(result) or s(a.get("name")) or next(iter(a.get("ips") or []), "")


def _score(value):
    """A number, or None for anything else (such as "N/A"); never estimated."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def _apa(value):
    v = s(value).lower()
    return v if v in _ACTIVITY else None


# --- classification ---

def _is_was(result) -> bool:
    return any(s(x).upper() == "WAS" for x in result.sources) or bool(result.urls)


def internet_facing(result) -> bool:
    """A WAS finding, or a public IP (documentation ranges count as public)."""
    if _is_was(result):
        return True
    for ip in result.asset.get("ips") or []:
        try:
            addr = ipaddress.ip_address(s(ip))
        except ValueError:
            continue
        if addr.is_global or any(addr in net for net in _PUBLIC_STANDINS if addr.version == 4):
            return True
    return False


def _actionable(result) -> bool:
    return any(v.code in ACTIONABLE for _, v in result.installs)


def _answers(rules, result) -> tuple:
    """(rules.exposure answer per actionable install, hook errors). An error or a non-dict
    answer counts as unknown."""
    hook = getattr(rules, "exposure", None)
    if not callable(hook):
        return [], 0
    out, errors = [], 0
    for inst, v in result.installs:
        if v.code not in ACTIONABLE:
            continue
        try:
            got = hook(inst, copy.deepcopy(result.asset))
        except Exception as exc:
            print("WARN: rules error on %s: exposure: %s" % (result.key, exc), file=sys.stderr)
            got, errors = None, errors + 1
        out.append(got if isinstance(got, dict) else {})
    return out, errors


def _exposure(result, rules) -> tuple:
    """(internet_facing, serves_requests, hook errors); see exposure_of."""
    default = (internet_facing(result), True)
    answers, errors = _answers(rules, result)
    if not answers:
        return default + (errors,)
    got = []
    for i, field in enumerate(("internet_facing", "serves_requests")):
        per = [a.get(field) if isinstance(a.get(field), bool) else default[i] for a in answers]
        got.append(any(per))
    return got[0], got[1] or result.output_truncated or _is_was(result), errors


def exposure_of(result, rules) -> tuple:
    """(internet_facing, serves_requests). Each actionable install's non-None hook answer
    replaces the kit default for that install, and any True wins, so unknown never lowers
    priority. Truncated output or a WAS finding always counts as serving requests."""
    return _exposure(result, rules)[:2]


def _bucket(result, facing: bool, serves: bool) -> str:
    if not _actionable(result):
        return "VERIFY"
    if facing:
        return "FIRST"
    return "NEXT" if serves else "SOON"


def bucket(result, rules) -> str:
    return _bucket(result, *exposure_of(result, rules))


def _num(value) -> str:
    return "%g" % value if isinstance(value, (int, float)) else s(value)


def reason(result, rules) -> str:
    """One line on why this asset sits where it does; missing scores are left out."""
    return _reason(result, *exposure_of(result, rules))


def _reason(result, facing: bool, serves: bool) -> str:
    a = result.asset
    if not _actionable(result):
        labels = list(dict.fromkeys(label(v.code) for _, v in result.installs
                                    if v.code in VERIFY_FIRST))
        return "; ".join(labels) or "No install to verify"
    if facing:
        parts = ["internet-facing (%s)" % ("WAS" if _is_was(result) else
                                           "public IP" if internet_facing(result) else
                                           "per component check")]
    else:
        where = "internal" if a.get("ips") else "no public IP recorded"
        parts = [where if serves else where + ", no sign it serves requests"]
    if _apa(a.get("apa_level")):
        parts.append("%s attack path" % _apa(a.get("apa_level")))
    if _score(a.get("acr")) is not None:
        parts.append("ACR " + _num(_score(a.get("acr"))))
    text = ", ".join(parts)
    mitigations = list(dict.fromkeys(s(v.detail) or label(v.code) for _, v in result.installs
                                     if v.code == "mitigated"))
    if mitigations:
        text += "; mitigation: " + "; ".join(mitigations)
    return text


def _sort_key(result):
    """APA level, then ACR, then AES (highest first, missing last), then name, then key."""
    a = result.asset

    def score(v):
        return (v is None, -(v or 0))
    return (_ACTIVITY.get(_apa(a.get("apa_level")), 2), score(_score(a.get("acr"))),
            score(_score(a.get("aes"))), s(a.get("name")).lower(), result.key)


def _worst(result):
    """(install, verdict) whose actionable verdict is worst: it sets action and fix target."""
    codes = {v.code for _, v in result.installs}
    code = next((c for c in WORST if c in ACTIONABLE and c in codes), None)
    return next(((i, v) for i, v in result.installs if v.code == code), (None, None))


def _headline(result) -> str:
    codes = {v.code for _, v in result.installs}
    return next((c for c in WORST if c in codes), "")


def _ev(e) -> dict:
    """Evidence (namedtuple or dict) as the schema's evidence object."""
    get = e.get if isinstance(e, dict) else (lambda f: getattr(e, f, ""))
    return {f: s(get(f)) for f in _EVIDENCE_FIELDS}


def _plugin_ids(result) -> list:
    ids = {x["reference_id"] for _, v in result.installs for x in map(_ev, v.evidence)
           if x["type"] == "tenable-plugin" and x["reference_id"].isdigit()}
    return sorted(ids)


def verification(result) -> dict:
    return {"rescan": True, "plugins_should_stop": _plugin_ids(result)}


def next_step(result) -> str:
    codes = {v.code for _, v in result.installs}
    if "unknown" in codes and result.credential_state in ("failed", "not-credentialed"):
        text = ("Run Auth Failure Analyzer: analyze auth failures on " + _analyzer_target(result)
                if result.credential_state == "failed"
                else "Configure credentialed scans and rescan")
    elif "conflict" in codes:
        text = "Resolve conflicting evidence"
    elif "likely-patched" in codes:
        text = "Rescan with credentials after the next plugin update to confirm"
    elif result.credential_state == "credentialed":
        text = "Rescan the host and review the detection plugin output"
    else:  # not-applicable (a WAS URL or image): credentials are not the question
        text = "Rescan the host and review the plugin output"
    if result.asset.get("unpatched_scan") is False:
        text += "; turn on Scan for Unpatched Vulnerabilities"
    return text


def _stale(asset: dict, generated_at: datetime) -> bool:
    try:
        seen = date.fromisoformat(s(asset.get("last_seen"))[:10])
    except ValueError:
        return False
    return (generated_at.date() - seen).days > STALE_DAYS


# --- plan ---

def _bool_or_none(value):
    return value if isinstance(value, bool) else None


def _components(rules, faq: dict) -> list:
    out = []
    for c in rules.COMPONENTS:
        f = component_faq(rules, faq, c.get("id", ""))
        ex = f.get("exploitation") if isinstance(f.get("exploitation"), dict) else {}
        out.append({
            "id": s(f.get("id")), "name": s(f.get("name")),
            "cves": [s(x).upper() for x in f.get("cves") or [] if s(x)],
            "fixed": {s(k): s(v) for k, v in (f.get("fixed") or {}).items()},
            "faq_url": s(f.get("faq_url")) or s(rules.FAQ_URL),
            "exploitation": {"in_the_wild": _bool_or_none(ex.get("in_the_wild")),
                             "kev": _bool_or_none(ex.get("kev")),
                             "kev_date": s(ex.get("kev_date")),
                             "public_poc": _bool_or_none(ex.get("public_poc")),
                             "as_of": s(ex.get("as_of"))},
            "interim_mitigations": [s(m) for m in f.get("mitigations") or [] if s(m)],
            "impact_ceiling": {s(k): s(v) for k, v in (f.get("impact_ceiling") or {}).items()},
        })
    return out


def _sources(run, rules) -> list:
    """Every input the plan rests on: Tenable Hexa, the FAQ, then each vendor feed.

    A feed that failed or was skipped is published with its status and error, so the report
    and the render warnings name it instead of the run looking complete (I3)."""
    faq = run.faq if isinstance(run.faq, dict) else {}
    findings = run.findings if isinstance(run.findings, list) else []
    out = [{"source": "tenable-hexa", "cve": "", "url": "", "fetched_at": "",
            "status": "ok" if findings else "skipped",
            "error": "" if findings else "no findings recorded; Tenable was not read"},
           {"source": "tenable-faq", "cve": "", "url": s(faq.get("url")) or s(rules.FAQ_URL),
            "fetched_at": s(faq.get("read_at")),
            "status": "ok" if faq else "skipped",
            "error": "" if faq else "faq.json not read; rules module defaults used"}]
    advisories = getattr(run, "advisories", None)
    for e in advisories.sources() if advisories is not None else []:
        status = s(e.get("status")) or "failed"
        error = s(e.get("error"))
        if status not in ("ok", "failed", "skipped"):
            error = error or "unrecognised status %r" % status
            status = "failed"
        out.append({"source": s(e.get("source")), "cve": s(e.get("cve")),
                    "url": s(e.get("url")), "fetched_at": s(e.get("fetched_at")),
                    "status": status, "error": error})
    return out


def _install(inst, verdict) -> dict:
    ev = [_ev(e) for e in verdict.evidence]
    plugin = s(inst.source_plugin) or next(
        (e["reference_id"] for e in ev
         if e["type"] == "tenable-plugin" and e["reference_id"].isdigit()), "")
    return {"component": s(inst.component), "version": s(inst.version),
            "package": s(inst.package), "path": s(inst.path), "port": s(inst.port),
            "source_plugin": plugin, "verdict": verdict.code, "verdict_label": label(verdict.code),
            "verdict_detail": s(verdict.detail), "rule": s(verdict.rule),
            "confidence": verdict.confidence, "truncated": bool(inst.truncated), "evidence": ev}


def _entry(result, rules, owners, components: dict, generated_at, facing, serves) -> dict:
    a = result.asset
    owner, source = owner_for(result.key, a, owners)
    compromise = facing and _actionable(result)
    mitigations = []
    for inst, _ in result.installs:
        for m in components.get(inst.component, {}).get("interim_mitigations", []):
            if m not in mitigations:
                mitigations.append(m)
    return {
        "key": result.key, "asset_id": _asset_id(result),
        "hostname": s(a.get("name")),
        "fqdn": s(next(iter(a.get("fqdns") or []), "")),
        "ip": s(next(iter(a.get("ips") or []), "")),
        "url": s(next(iter(result.urls), "")),
        "owner": owner, "owner_source": source,
        "bucket": _bucket(result, facing, serves), "rank": None,
        "reason": _reason(result, facing, serves),
        "compromise_note": compromise_note(rules) if compromise else "",
        "action": None, "fix_target": None,
        "installs": [_install(i, v) for i, v in result.installs],
        "flags": {"internet_facing": facing, "serves_requests": serves,
                  "possible_compromise": compromise, "stale": _stale(a, generated_at),
                  "output_truncated": bool(result.output_truncated),
                  "credential_state": result.credential_state,
                  "unpatched_scan": _bool_or_none(a.get("unpatched_scan")),
                  "unowned": source == "unassigned",
                  "eol": any(v.code == "eol" for _, v in result.installs)},
        "interim_mitigations": mitigations,
        "verification": verification(result),
        "context": {"aes": _score(a.get("aes")), "acr": _score(a.get("acr")),
                    "apa_level": _apa(a.get("apa_level")), "last_seen": s(a.get("last_seen"))},
    }


def compromise_note(rules) -> str:
    """The note on internet-facing actionable hosts; worded without a date when SINCE is blank."""
    since = s(getattr(rules, "SINCE", ""))
    if not since:
        return "Assume compromise; check for signs of exploitation."
    return "Assume compromise; check for exploitation since %s." % since


def _action(result, components: dict) -> tuple:
    """(action, fix_target) from the worst actionable install; never empty for an item.
    The rules module's action wins; otherwise the fallback fits the verdict (R17)."""
    inst, v = _worst(result)
    comp = components.get(inst.component, {})
    name = comp.get("name") or inst.component or "the component"
    target = s(v.fix_target)
    fallback = {
        "vulnerable": ("Update %s to %s" % (name, target) if target
                       else "Apply the vendor fix for %s" % name),
        "eol": "Upgrade %s off the end-of-life release line" % name,
        "no-vendor-fix": ("No vendor fix yet for %s: apply the interim mitigations and "
                          "isolate the asset" % name),
        "mitigated": "Keep the mitigation in place, then apply the vendor fix for %s" % name,
    }[v.code]
    return (s(v.action) or fallback,
            target or ", ".join(comp.get("cves") or []) or "vendor fix")


def build_plan(results, run, rules, owners, generated_at: datetime,
               rules_errors: int = 0) -> dict:
    faq = run.faq if isinstance(run.faq, dict) else {}
    components = _components(rules, faq)
    by_id = {c["id"]: c for c in components}
    coverage = {"by_verdict": dict.fromkeys(VERDICTS, 0),
                "by_bucket": dict.fromkeys(BUCKETS + ("VERIFY",), 0),
                "by_credential_state": dict.fromkeys(_CREDENTIAL_STATES, 0),
                "by_owner_source": {"owner-file": 0, "unassigned": 0},
                "unowned_actionable": 0, "eol_assets": 0, "rules_errors": int(rules_errors),
                "output_truncated_assets": []}
    ranked: dict = {b: [] for b in BUCKETS}
    verify_first = []
    for r in results:
        coverage["by_credential_state"][r.credential_state] += 1
        if not r.installs:
            continue
        facing, serves, errors = _exposure(r, rules)
        coverage["rules_errors"] += errors
        entry = _entry(r, rules, owners, by_id, generated_at, facing, serves)
        counts = coverage["by_owner_source"]
        counts[entry["owner_source"]] = counts.get(entry["owner_source"], 0) + 1
        coverage["by_verdict"][_headline(r)] += 1
        coverage["eol_assets"] += entry["flags"]["eol"]
        if r.output_truncated:
            coverage["output_truncated_assets"].append(r.key)
        if _actionable(r):
            entry["action"], entry["fix_target"] = _action(r, by_id)
            ranked[entry["bucket"]].append((_sort_key(r), entry))
            coverage["unowned_actionable"] += entry["flags"]["unowned"]
        elif any(v.code in VERIFY_FIRST for _, v in r.installs):
            entry["next_step"] = next_step(r)
            verify_first.append((_sort_key(r)[3:], entry))
    items = []
    for b in BUCKETS:
        for _, entry in sorted(ranked[b], key=lambda t: t[0]):
            entry["rank"] = len(items) + 1
            items.append(entry)
        coverage["by_bucket"][b] = len(ranked[b])
    coverage["by_bucket"]["VERIFY"] = len(verify_first)
    return {"schema_version": SCHEMA_VERSION, "generated_at": generated_at.isoformat(),
            "skill": {"name": s(rules.SKILL_NAME), "version": s(rules.SKILL_VERSION),
                      "kit_version": kit_version()},
            "components": components, "sources": _sources(run, rules),
            "coverage": coverage, "items": items,
            "verify_first": [e for _, e in sorted(verify_first, key=lambda t: t[0])],
            "handoffs": handoffs(results)}


# --- Auth Failure Analyzer handoff ---

def handoffs(results) -> list:
    ids = [r.key for r in results if r.credential_state == "failed"]
    if not ids:
        return []
    return [{"target": "auth-failure-analyzer", "reason": "credentials failed",
             "file": "handoffs/auth-followup.txt", "asset_ids": ids}]


def auth_followup(results) -> str:
    """Text for auth-followup.txt: the listing link, one example per plugin, then every host."""
    groups: dict = {}
    for r in results:
        if r.credential_state != "failed":
            continue
        ids = sorted({int(x) for x in r.asset.get("auth_plugins") or []
                      if str(x).isdigit()} & hexa.FAILURE_IDS)
        for pid in ids:
            groups.setdefault(pid, []).append(r)
    lines = [AUTH_URL, ""]
    if not groups:
        lines.append("No hosts with failed credentials.")
    for pid in sorted(groups):
        hosts = groups[pid]
        lines.append("Plugin %d, %d host%s. Example: analyze auth failures on %s"
                     % (pid, len(hosts), "" if len(hosts) == 1 else "s",
                        _analyzer_target(hosts[0])))
    if groups:
        lines.append("")
    for pid in sorted(groups):
        for r in groups[pid]:
            a = r.asset
            lines.append("\t".join([_asset_id(r), s(a.get("name")),
                                    next(iter(a.get("ips") or []), ""), str(pid)]))
    return "\n".join(lines) + "\n"

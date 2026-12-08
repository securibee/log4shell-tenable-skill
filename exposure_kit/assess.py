"""Assess a run folder: group findings per asset, parse installs, judge each through rules.

The per-skill rules module supplies ``COMPONENTS``, ``parse_installs`` and ``judge``. The kit
owns everything else, including the rule that unknown never counts as safe (``enforce``).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import NamedTuple, Optional
from urllib.parse import urlparse

from . import hexa
from .advisories import Advisories, modules_for
from .model import CONFIDENCE, SAFE, VERDICTS, AssetEvidence, Install, Verdict, s

ASSET_FIELDS = ("name", "ips", "fqdns", "os", "sensors", "auth_plugins", "unpatched_scan",
                "http_service", "aes", "acr", "apa_level", "owner_tag", "last_seen")
_LISTS = {"ips", "fqdns", "sensors", "auth_plugins"}


class Run(NamedTuple):
    findings: list
    assets: dict
    plugins: list
    faq: dict
    advisories: Optional[Advisories] = None  # None when the run folder has no advisories/


class AssetResult(NamedTuple):
    key: str
    asset: dict
    installs: list       # [(Install, Verdict)]
    credential_state: str
    output_truncated: bool
    sources: set
    urls: list


# --- loading ---

def _read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if default is None:
            raise
        return default
    except ValueError as exc:
        raise ValueError("%s: invalid JSON: %s" % (path, exc)) from None


def _read_jsonl(path: Path) -> list:
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as exc:
            raise ValueError("%s line %d: %s" % (path, n, exc)) from None
        if not isinstance(row, dict):
            raise ValueError("%s line %d: not a JSON object" % (path, n))
        rows.append(row)
    return rows


def load_run(run_dir, rules=None) -> Run:
    """findings.jsonl and assets.json are required; the rest default to empty.

    advisories/ (written by fetch_advisories.py) is read offline when present, with the
    AppStream modules taken from the rules' COMPONENTS; without it advisories is None.
    """
    d = Path(run_dir)
    findings = _read_jsonl(d / "findings.jsonl")
    advisories = None
    if (d / "advisories").is_dir():
        advisories = Advisories.load(d, modules_for(getattr(rules, "COMPONENTS", None)))
    return Run(findings, _read_json(d / "assets.json"),
               _read_json(d / "plugins.json", []), _read_json(d / "faq.json", {}), advisories)


# --- credentials ---

def _ids(values) -> set:
    out = set()
    for v in values or []:
        try:
            out.add(int(v))
        except (TypeError, ValueError):
            pass
    return out


def _is_url(key: str) -> bool:
    return (key or "").lower().startswith(("http://", "https://"))


def _vm_sensor(sensor: str) -> bool:
    return sensor == "vm" or any(t in sensor for t in ("nessus", "agent", "scanner",
                                                       "vulnerability management"))


def credential_state(asset: dict, key: str = "") -> str:
    """credentialed | not-credentialed | failed | not-applicable (WAS URL, image)."""
    sensors = [s(x).lower() for x in asset.get("sensors") or []]
    auth = _ids(asset.get("auth_plugins"))
    if _is_url(key) or not (auth or any(_vm_sensor(x) for x in sensors)):
        return "not-applicable"
    if any("agent" in x for x in sensors) or (auth & hexa.SUCCESS_IDS and not auth & hexa.FAILURE_IDS):
        return "credentialed"
    return "failed" if auth & hexa.FAILURE_IDS else "not-credentialed"


# --- faq ---

def component_faq(rules, faq: dict, component_id: str) -> dict:
    """The COMPONENTS entry, copied, with faq.json values present (not None or empty) on top."""
    base = next((c for c in rules.COMPONENTS if c.get("id") == component_id), {})
    out = copy.deepcopy(base)
    comps = faq.get("components") if isinstance(faq, dict) else None
    entry = comps.get(component_id) if isinstance(comps, dict) else None
    for k, v in (entry.items() if isinstance(entry, dict) else ()):
        if v is not None and v != "" and v != [] and v != {}:
            out[k] = copy.deepcopy(v)
    return out


# --- enforce ---

def _ev_type(e) -> str:
    return s(e.get("type") if isinstance(e, dict) else getattr(e, "type", ""))


def _check(verdict) -> tuple:
    """(verdict made safe to use, rules-error message or '')."""
    if not isinstance(verdict, Verdict):
        msg = "rules error: judge returned %s, not a Verdict" % type(verdict).__name__
        return Verdict("unknown", "rules-error", [], detail=msg), msg
    raw_evidence = verdict.evidence
    if raw_evidence is None:
        evidence = []
    elif isinstance(raw_evidence, (list, tuple)):
        evidence = list(raw_evidence)
    else:
        msg = "rules error: verdict evidence is %s, not a list" % type(raw_evidence).__name__
        return Verdict("unknown", "rules-error", [], detail=msg), msg
    if not isinstance(verdict.code, str) or verdict.code not in VERDICTS:
        msg = "rules error: verdict code %r is not in the vocabulary" % (verdict.code,)
        return Verdict("unknown", "rules-error", evidence, detail=msg), msg
    v = verdict._replace(evidence=evidence)
    if v.confidence not in CONFIDENCE:
        v = v._replace(confidence="low")
    if v.code in SAFE and not any(_ev_type(e) not in ("", "absence") for e in evidence):
        v = v._replace(code="unknown", detail="no positive evidence for %s" % v.code,
                       confidence="low")
    return v, ""


def enforce(verdict) -> Verdict:
    """Out-of-vocabulary code -> unknown; SAFE without positive evidence -> unknown. Never raises."""
    try:
        return _check(verdict)[0]
    except Exception as exc:  # a broken Verdict subclass or evidence object
        return Verdict("unknown", "rules-error", [], detail="rules error: %s" % exc)


# --- assets ---

def _as_list(value) -> list:
    """A list field from assets.json: a missing value is [], a scalar a one-item list."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _asset(raw, rows: list) -> dict:
    """Contract fields only, so no stray field (such as auth output) is carried on."""
    raw = raw if isinstance(raw, dict) else {}
    a = {f: (_as_list(raw.get(f)) if f in _LISTS else raw.get(f)) for f in ASSET_FIELDS}
    if not raw:
        a["name"] = s(rows[0].get("asset")) or urlparse(s(rows[0].get("url"))).hostname or ""
        a["ips"] = sorted({s(r.get("ip")) for r in rows} - {""})
        a["fqdns"] = sorted({s(r.get("fqdn")) for r in rows} - {""})
        a["sensors"] = sorted({s(r.get("source")) for r in rows} - {""})
        a["os"] = ""
    if not a["last_seen"]:
        a["last_seen"] = max((s(r.get("last_seen")) for r in rows), default="")
    return a


def _join(row: dict, vm: dict) -> Optional[str]:
    host = (urlparse(s(row.get("url"))).hostname or s(row.get("fqdn"))).lower()
    ip = s(row.get("ip"))
    hits = [k for k, (names, ips) in vm.items()
            if (host and (host in names or host in ips)) or (ip and ip in ips)]
    return hits[0] if len(hits) == 1 else None


def _group(run: Run, assets: dict) -> dict:
    """Asset key -> rows. WAS rows join a VM asset on a unique host or IP match, else key by URL."""
    groups: dict = {}
    was = []
    for row in run.findings or []:
        if not isinstance(row, dict):
            continue
        if s(row.get("source")).upper() == "WAS":
            was.append(row)
        elif hexa.asset_key(row):
            groups.setdefault(hexa.asset_key(row), []).append(row)
    vm = {}  # VM asset key -> (fqdns, ips) a WAS row can join on
    for k, rows in groups.items():
        if any(s(r.get("source")).upper() == "VM" for r in rows):
            a = _asset(assets.get(k), rows)
            vm[k] = ({s(x).lower() for x in a["fqdns"] + [r.get("fqdn") for r in rows]} - {""},
                     {s(x) for x in a["ips"] + [r.get("ip") for r in rows]} - {""})
    for row in was:
        k = _join(row, vm) or s(row.get("url")) or hexa.asset_key(row)
        if k:
            groups.setdefault(k, []).append(row)
    return groups


# --- installs ---

def _detecting(rules) -> dict:
    """Detection plugin ID -> (component id, position in that component's detection_plugins)."""
    out = {}
    for c in rules.COMPONENTS:
        for i, pid in enumerate(c.get("detection_plugins") or []):
            out.setdefault(s(pid), (c.get("id", ""), i))
    return out


def _row_component(rules, row: dict) -> str:
    """The component a CVE or package row belongs to: a unique CVE overlap first, then a
    unique detection-plugin match, then the only component a skill has.

    A multi-component skill that gives no unique basis gets "": the kit refuses to guess,
    because a wrong component attributes a fix to the wrong product. R12 uses this per
    component, so an unrelated row can no longer drop another component's installs."""
    pid, cves = s(row.get("plugin_id")), set(row.get("cves") or [])
    for test in (lambda c: cves & set(c.get("cves") or []),
                 lambda c: pid in {s(p) for p in c.get("detection_plugins") or []}):
        hits = [c for c in rules.COMPONENTS if test(c)]
        if len(hits) == 1:
            return hits[0].get("id", "")
    comps = rules.COMPONENTS or []
    return comps[0].get("id", "") if len(comps) == 1 else ""


def _no_output(component: str, plugin_id: str, rule: str, detail: str,
               truncated: bool = False) -> tuple:
    return (Install(component, truncated=truncated, source_plugin=plugin_id),
            Verdict("unknown", rule, [], detail=detail))


class _Errors:
    def __init__(self):
        self.count = 0

    def warn(self, key: str, msg) -> None:
        self.count += 1
        print("WARN: rules error on %s: %s" % (key, msg), file=sys.stderr)


def _parse(rules, key: str, plugin_id: str, text: str, errors: _Errors) -> tuple:
    """(installs or None on a rules error, the error text)."""
    try:
        got = rules.parse_installs(plugin_id, text)
        return [i for i in got or [] if isinstance(i, Install)], ""
    except Exception as exc:
        errors.warn(key, exc)
        return None, s(exc)


def _installs(rules, key: str, rows: list, errors: _Errors) -> tuple:
    """([(Install, preset Verdict or None)], output truncated) for one asset, merged.

    Every step is per component (ruling C1/I1/I2): a detection row, a package finding or a
    vulnerable row for one component never suppresses another component's evidence. A
    component with no parsed install gets a synthetic install from its own vulnerable rows;
    only that component's placeholders are then dropped.
    """
    detecting = _detecting(rules)
    pending, truncated = [], False
    det_parsed: set = set()  # components a detection plugin parsed an install for

    for r in rows:
        if r.get("role") != "detection":
            continue
        pid, output = s(r.get("plugin_id")), r.get("output") or ""
        cut = hexa.is_truncated(output)
        truncated = truncated or cut
        component = detecting.get(pid, (None, None))[0]
        if component is None:  # an undeclared detection plugin: the asset still shows up
            pending.append(_no_output(_row_component(rules, r), pid, "no-output",
                                      "detection plugin not declared in COMPONENTS", cut))
            continue
        got, err = _parse(rules, key, pid, output, errors) if output else ([], "")
        if got is None:
            pending.append(_no_output(component, pid, "rules-error",
                                      "rules error: parse failed: %s" % err, cut))
            continue
        if not got:
            detail = ("plugin output truncated before any install" if cut else
                      "no install found in plugin output" if output else
                      "plugin output not retrieved")
            pending.append(_no_output(component, pid, "no-output", detail, cut))
        for i in got:
            det_parsed.add(component)
            pending.append((i._replace(component=i.component or component,
                                       source_plugin=i.source_plugin or pid,
                                       truncated=i.truncated or cut), None))

    # Package findings belong to the components no detection plugin parsed on this asset.
    for r in rows:
        if r.get("role") != "package":
            continue
        pid = s(r.get("plugin_id")) or "package"
        attributed = _row_component(rules, r)
        got, err = _parse(rules, key, "package", s(r.get("plugin_name")), errors)
        if got is None:
            pending.append(_no_output(attributed, pid, "rules-error",
                                      "rules error: package finding parse failed: %s" % err))
            continue
        if not got:  # an unparsed package row must not make the asset vanish (I2)
            pending.append(_no_output(attributed, pid, "no-output",
                                      "package finding not parsed"))
            continue
        for i in got:
            component = i.component or attributed
            if component and component in det_parsed:
                continue  # the detection plugin already reports this component
            pending.append((i._replace(component=component, source_plugin=i.source_plugin or pid),
                            None))

    # R12, per component: a component with no install gets one synthetic install per
    # distinct vulnerable row of its own. Placeholders are not installs; they survive until
    # their own component has an install, then give way to it.
    parsed = [p for p in pending if p[1] is None]
    have = {i.component for i, _ in parsed}
    found: dict = {}
    for r in rows:
        if r.get("role") != "vulnerable":
            continue
        component = _row_component(rules, r)
        if component and component in have:
            continue
        i = Install(component, version=s(r.get("version")),
                    source_plugin=s(r.get("plugin_id")), port=s(r.get("port")))
        found.setdefault((i.component, i.version, i.source_plugin, i.port), (i, None))
    have |= {i.component for i, _ in found.values()}
    kept = [p for p in pending if p[1] is None or p[0].component not in have]
    rank = lambda p: detecting.get(p[0].source_plugin, ("", len(detecting)))[1]
    merged: dict = {}
    for inst, preset in sorted(kept, key=rank):
        k = (inst.component, inst.path or inst.package, inst.version)
        if k in merged:
            old, old_preset = merged[k]
            merged[k] = (old._replace(truncated=old.truncated or inst.truncated), old_preset)
        else:
            merged[k] = (inst, preset)
    return list(merged.values()) + list(found.values()), truncated


# --- assess ---

def _judge(rules, key: str, install: Install, asset: dict, evidence: AssetEvidence,
           errors: _Errors) -> Verdict:
    try:
        raw = rules.judge(install, copy.deepcopy(asset), evidence)
    except Exception as exc:
        errors.warn(key, exc)
        return Verdict("unknown", "rules-error", [], detail="rules error: %s" % exc)
    try:
        verdict, msg = _check(raw)
    except Exception as exc:
        verdict, msg = enforce(raw), str(exc)
    if msg:
        errors.warn(key, msg)
    return verdict


def assess(run: Run, rules) -> tuple:
    """(one AssetResult per asset key sorted by key, number of rules errors)."""
    assets = run.assets if isinstance(run.assets, dict) else {}
    faq = run.faq if isinstance(run.faq, dict) else {}
    advisories = getattr(run, "advisories", None)
    errors = _Errors()
    out = []
    for key, rows in sorted(_group(run, assets).items()):
        asset = _asset(assets.get(key), rows)
        context: dict = {}
        for r in rows:
            if r.get("role") == "context":
                context.setdefault(s(r.get("plugin_id")), []).append(r.get("output") or "")
        cve_findings = [r for r in rows if r.get("role") == "vulnerable"]
        pending, truncated = _installs(rules, key, rows, errors)
        pairs = []
        for inst, preset in pending:
            if preset is None:
                ev = AssetEvidence(cve_findings, context,
                                   component_faq(rules, faq, inst.component), advisories)
                preset = _judge(rules, key, inst, asset, ev, errors)
            pairs.append((inst, preset))
        out.append(AssetResult(
            key, asset, pairs, credential_state(asset, key), truncated,
            {s(r.get("source")) for r in rows} - {""},
            sorted({s(r.get("url")) for r in rows if s(r.get("source")).upper() == "WAS"} - {""})))
    return out, errors.count

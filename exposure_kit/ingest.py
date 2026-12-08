"""Ingest Hexa tool results straight from the Claude Code session transcript (stdlib only).

MCP results reach the model, not the shell, so piping each one through ``collect`` made the
agent retype every result: slow, costly, and one typo away from corrupt evidence. Claude Code
already records each tool call and its full result in the session transcript
(``~/.claude/projects/<project>/<session>.jsonl``; a result too large for the context is
saved beside it under ``<session>/tool-results/``). This module reads those records and
routes each Hexa result to the matching ``collect`` merge by tool name and arguments, so the
evidence in the run folder is byte-for-byte what Tenable returned.

``start_run`` stamps ``run.json`` with the start time; only calls made after it count.
``ingested.json`` remembers each call already merged, so ingest can run as often as needed.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from . import collect, hexa
from .model import s

TOOLS = {
    "plugins_search_plugins", "workbenches_get_vulnerability_outputs",
    "tenable_one_search_findings", "workbenches_get_asset_info", "tenable_one_search_assets",
}
HTTP_PLUGIN = "10107"
MAX_AGE_DAYS = 2
_SAVED = re.compile(r"(?:Output has been saved to|Full output saved to:)[ \t]*(\S+?)\.?(?:\s|$)")


# --- run marker -----------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse_ts(value: str):
    v = s(value)
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def start_run(run_dir, now: str = "") -> str:
    """Create the run folder and stamp its start time once; returns the start time."""
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    path = run / "run.json"
    meta = collect._read_json(path, {})
    if not meta.get("started_at"):
        meta["started_at"] = now or _now_iso()
        collect._write_json(path, meta)
    return meta["started_at"]


def _started_at(run: Path):
    meta = collect._read_json(run / "run.json", {})
    ts = _parse_ts(meta.get("started_at", ""))
    if ts is None:
        raise ValueError("%s has no run.json; run `collect start %s` first" % (run, run))
    return ts


# --- transcripts ----------------------------------------------------------

def default_projects() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR") or str(Path.home() / ".claude")
    return Path(base).expanduser() / "projects"


def find_transcripts(run_dir, projects=None, now: float | None = None) -> list[Path]:
    """Recent session transcripts that ran ``collect start`` on this run (``<parent>/<run>``).

    A transcript that only mentions the run is not it: another session may have read the
    folder while making Hexa calls of its own."""
    run = Path(run_dir)
    root = Path(projects) if projects else default_projects()
    if not root.is_dir():
        return []
    needle = "%s/%s" % (run.parent.name, run.name)
    cutoff = (now if now is not None else time.time()) - MAX_AGE_DAYS * 86400
    found = []
    for path in root.rglob("*.jsonl"):
        try:
            if path.stat().st_mtime < cutoff:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if needle in text and _started_here(text, needle):
            found.append(path)
    return sorted(found)


def _started_here(text: str, needle: str) -> bool:
    """True when a Bash call in this transcript ran ``collect start`` on the run."""
    for line in text.splitlines():
        if "collect start" not in line or needle not in line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        for block in (record.get("message") or {}).get("content") or []:
            if not isinstance(block, dict) or block.get("type") != "tool_use":
                continue
            command = s((block.get("input") or {}).get("command"))
            if "exposure_kit.collect start" in command and needle in command:
                return True
    return False


def _result_text(record: dict, block: dict):
    tur = record.get("toolUseResult")
    if isinstance(tur, str):
        return tur
    content = block.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(c.get("text", "") for c in content
                       if isinstance(c, dict) and c.get("type") == "text")
    return ""


def _saved_file(text: str, transcript: Path):
    """(path or None, error) for a result the harness saved to a file instead."""
    head = text[:2000]
    if "saved to" not in head:
        return None, ""
    m = _SAVED.search(head)
    if not m:
        return None, ""
    path = Path(m.group(1)).expanduser()
    try:
        path.resolve().relative_to(transcript.parent.resolve())
    except ValueError:
        return None, "saved result %s is outside the session folder" % path
    if not path.is_file():
        return None, "saved result %s is missing" % path
    return path, ""


def read_calls(transcript: Path) -> list[dict]:
    """Every MCP tool call in the transcript with its result text, in order."""
    uses, calls = {}, []
    for line in Path(transcript).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        content = (record.get("message") or {}).get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use" and s(block.get("name")).startswith("mcp__"):
                uses[block.get("id")] = {"id": block.get("id"), "name": block["name"],
                                         "input": block.get("input") or {},
                                         "ts": _parse_ts(record.get("timestamp", ""))}
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in uses:
                call = dict(uses.pop(block["tool_use_id"]))
                text = _result_text(record, block)
                error = "tool returned an error" if block.get("is_error") else ""
                if not error:
                    path, error = _saved_file(text, Path(transcript))
                    if path is not None:
                        text = path.read_text(encoding="utf-8", errors="replace")
                text = hexa.unwrap_result(text)
                if not error and text.lstrip().startswith("Error"):
                    error = "tool returned an error"
                call.update(text=text, error=error)
                calls.append(call)
    return calls


# --- routing --------------------------------------------------------------

def short_name(name: str) -> str:
    parts = s(name).split("__", 2)
    return parts[2] if len(parts) == 3 and parts[0] == "mcp" else ""


def _filters(args: dict) -> dict:
    """property -> list of values from a call's ``filters`` (a JSON string or a list)."""
    raw = args.get("filters")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    out = {}
    for f in raw or []:
        if isinstance(f, dict) and f.get("property"):
            value = f.get("value")
            values = value if isinstance(value, list) else [value]
            out.setdefault(s(f["property"]), []).extend(s(v) for v in values)
    return out


def _roles(components) -> dict:
    roles = {hexa.UNPATCHED_SCAN_PLUGIN: "context"}
    for c in components or []:
        for p in c.get("context_plugins") or []:
            roles[s(p)] = "context"
        for p in c.get("detection_plugins") or []:
            roles[s(p)] = "detection"
    return roles


def _product_source(values) -> str:
    joined = " ".join(values).upper()
    if "TENABLE:WAS" in joined:
        return "WAS"
    if "TENABLE:CLOUD" in joined:
        return "Cloud"
    return "VM"


def route(call: dict, roles: dict):
    """(action, kwargs, label) for one call, or (None, None, why) when it can't be routed."""
    tool, args = short_name(call["name"]), call["input"]
    if tool == "plugins_search_plugins":
        return "plugins", {}, "cve=%s" % s(args.get("cve"))
    if tool == "workbenches_get_asset_info":
        return "asset-info", {}, "asset=%s" % s(args.get("asset_id"))
    if tool == "workbenches_get_vulnerability_outputs":
        pid = s(args.get("plugin_id"))
        label = "plugin=%s age=%s" % (pid, s(args.get("age")) or "all")
        if pid not in roles:
            return None, None, label + " (plugin is not a detection or context plugin)"
        return "outputs", {"plugin_id": pid, "role": roles[pid]}, label
    f = _filters(args)
    if tool == "tenable_one_search_findings":
        offset = " offset=%s" % s(args.get("offset") or 0)
        ids = f.get("finding_detection_id") or []
        if len(ids) == 1:
            pid = ids[0]
            if pid in hexa.AUTH_PLUGIN_IDS:
                return "signals", {"signal": "auth", "plugin_id": pid}, "auth=%s%s" % (pid, offset)
            if pid == HTTP_PLUGIN:
                return "signals", {"signal": "http"}, "http=%s%s" % (pid, offset)
            return "findings", {"kind": "enum", "plugin_id": pid}, "enum=%s%s" % (pid, offset)
        cves = f.get("finding_cves") or []
        if len(cves) == 1:
            source = _product_source(f.get("product") or [])
            return ("findings", {"kind": "cve", "cve": cves[0], "source": source},
                    "cve=%s source=%s%s" % (cves[0], source, offset))
        if f.get("finding_name") and f.get("sensor_type"):
            return ("findings", {"kind": "package", "source": "Cloud"},
                    "package=%s%s" % (",".join(f["finding_name"]), offset))
        return None, None, "filters=%s" % (",".join(sorted(f)) or "none")
    if tool == "tenable_one_search_assets":
        offset = " offset=%s" % s(args.get("offset") or 0)
        if f.get("asset_id"):
            return "scores", {}, "assets=%d%s" % (len(f["asset_id"]), offset)
        if "apa_asset_critical_paths_count" in f:
            return "signals", {"signal": "apa-critical"}, "apa=critical" + offset
        if "apa_asset_high_paths_count" in f:
            return "signals", {"signal": "apa-high"}, "apa=high" + offset
        if any("agent" in v.lower() for vs in f.values() for v in vs):
            return "signals", {"signal": "agent"}, "agent" + offset
        return None, None, "filters=%s" % (",".join(sorted(f)) or "none")
    return None, None, ""


def _apply(run: Path, action: str, kw: dict, text: str) -> str:
    if action == "plugins":
        return "added=%d" % collect.merge_plugins(run, text)
    if action == "asset-info":
        return collect.format_asset_info(collect.collect_asset_info(run, text))
    if action == "outputs":
        added = collect.append_outputs(run, kw["plugin_id"], kw["role"], text,
                                       collect._plugin_source(run, kw["plugin_id"]))
        return collect.format_outputs(added, text)
    if action == "findings":
        return collect.format_findings(collect.collect_findings(
            run, text, kw["kind"], kw.get("cve", ""), kw.get("plugin_id", ""),
            kw.get("source", "VM")))
    if action == "scores":
        return collect.format_scores(collect.collect_scores(run, text))
    return collect.format_signals(collect.collect_signals(
        run, text, kw["signal"], kw.get("plugin_id", "")))


def ingest(run_dir, transcripts, components) -> dict:
    """Merge every new Hexa call from the transcripts into the run; one line per call."""
    run = Path(run_dir)
    started = _started_at(run)
    ledger_path = run / "ingested.json"
    ledger = collect._read_json(ledger_path, {})
    roles = _roles(components)
    calls, ids = [], set()
    for t in transcripts:
        for c in read_calls(Path(t)):
            if c["id"] in ids or short_name(c["name"]) not in TOOLS:
                continue
            if c["ts"] is None or c["ts"] < started:
                continue
            ids.add(c["id"])
            calls.append(c)
    # plugins.json feeds the enumeration name filter, so plugin searches go first
    calls.sort(key=lambda c: short_name(c["name"]) != "plugins_search_plugins")

    got = {"ingested": 0, "seen": 0, "unrouted": 0, "errors": 0, "lines": []}
    for c in calls:
        if c["id"] in ledger:
            got["seen"] += 1
            continue
        tool = short_name(c["name"])
        action, kw, label = route(c, roles)
        if c["error"]:
            got["errors"] += 1
            got["lines"].append("%s %s -> error: %s" % (tool, label, c["error"]))
            continue
        if action is None:
            got["unrouted"] += 1
            line = "%s %s -> unrouted" % (tool, label)
        else:
            try:
                line = "%s %s -> %s" % (tool, label, _apply(run, action, kw, c["text"]))
            except ValueError as e:
                got["errors"] += 1
                got["lines"].append("%s %s -> error: %s" % (tool, label, e))
                continue
            got["ingested"] += 1
        got["lines"].append(line)
        ledger[c["id"]] = line
        collect._write_json(ledger_path, ledger)
    return got

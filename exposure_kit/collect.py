"""Collect Hexa tool results into a run folder (stdlib only).

Every subcommand reads one tool result on stdin, merges it into a kit-owned file under the
run folder, is idempotent and prints one ``key=value`` summary line. The files are:

- ``findings.jsonl``  one row per asset and source (outputs, CVE, package findings)
- ``plugins.json``    one hit per plugin ID and sensor
- ``enumerated.json`` plugin ID -> asset IDs that returned that plugin's finding
- ``asset-info.json`` asset ID -> hostname, IPs, FQDN, OS, last seen, agent
- ``scores.json``     asset ID -> AES, ACR and the asset search's name
- ``signals.json``    asset ID -> APA level, auth plugin IDs, HTTP service, agent
- ``assets.json``     the merged inventory the renderer reads

The skill never writes these; when a parser is missing, that is a kit gap to report.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import hexa
from .model import s

ROLES = ("detection", "context", "vulnerable", "package")
SOURCES = ("VM", "WAS", "Cloud")
KINDS = ("cve", "enum", "package")
SIGNALS = ("auth", "http", "agent", "apa-high", "apa-critical")


# --- files ----------------------------------------------------------------

def _read_rows(path: Path) -> list[dict]:
    """Rows of an existing findings.jsonl; a torn line is skipped with a warning.

    The skill writes as it goes, so a run interrupted mid-line leaves a fragment. Refusing
    the whole file would make every later append fail, so the fragment is left alone and
    reported; the next append starts on a fresh line."""
    if not path.exists():
        return []
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            print("WARN: %s line %d is not valid JSON; skipped" % (path, n), file=sys.stderr)
    return rows


def _ends_with_newline(path: Path) -> bool:
    with path.open("rb") as fh:
        fh.seek(0, 2)
        if fh.tell() == 0:
            return True
        fh.seek(-1, 2)
        return fh.read(1) == b"\n"


def _append_rows(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("a", encoding="utf-8") as fh:
        if not _ends_with_newline(path):  # a torn last line ends here, not mid-JSON
            fh.write("\n")
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def _write_rows(path: Path, rows: list[dict]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                   encoding="utf-8")
    tmp.replace(path)


def _read_json(path: Path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    tmp.replace(path)


def _row(asset_id="", asset="", ip="", fqdn="", url="", source="VM", plugin_id="",
         plugin_name="", cves=None, role="detection", state="", output="", version="",
         port="", last_seen="") -> dict:
    """One findings.jsonl row, in the documented field order."""
    return {
        "asset_id": s(asset_id), "asset": s(asset), "ip": s(ip), "fqdn": s(fqdn),
        "url": s(url), "source": s(source) or "VM", "plugin_id": s(plugin_id),
        "plugin_name": s(plugin_name), "cves": list(cves or []), "role": s(role),
        "state": s(state), "output": output or "", "version": s(version), "port": s(port),
        "last_seen": s(last_seen),
    }


# --- outputs and plugins --------------------------------------------------

def append_outputs(run_dir, plugin_id: str, role: str, text: str, source: str = "VM") -> int:
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    path = run / "findings.jsonl"
    plugin_id = s(plugin_id)
    seen = {
        (hexa.asset_key(r), s(r.get("plugin_id")), r.get("output", ""))
        for r in _read_rows(path)
    }
    auth = plugin_id in hexa.AUTH_PLUGIN_IDS
    unpatched = plugin_id == hexa.UNPATCHED_SCAN_PLUGIN
    new = []
    for hosts, output in hexa.split_outputs(text):
        for host in hosts:
            row = _row(asset_id=host["asset_id"], asset=host["asset"],
                       ip=hexa.choose_ip(host["ips"]), fqdn=host["fqdn"], source=source,
                       plugin_id=plugin_id, role=role,
                       output="" if auth else hexa.redact_unpatched_scan(output)
                       if unpatched else output,
                       last_seen=host["last_seen"])
            if not hexa.has_identity(row):
                continue
            key = (hexa.asset_key(row), plugin_id, row["output"])
            if key in seen:
                continue
            seen.add(key)
            new.append(row)
    _append_rows(path, new)
    return len(new)


def merge_plugins(run_dir, text: str) -> int:
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    path = run / "plugins.json"
    plugins = _read_json(path, [])
    seen = {(s(p.get("plugin_id")), s(p.get("sensor"))) for p in plugins}
    added = 0
    for hit in hexa.parse_plugin_search(text):
        key = (hit["plugin_id"], hit["sensor"])
        if key in seen:
            continue
        seen.add(key)
        plugins.append(dict(hit, source=hexa.source_for_sensor(hit["sensor"])))
        added += 1
    if added:
        _write_json(path, plugins)
    return added


# --- search results -------------------------------------------------------

def _plugin_names(run: Path, plugin_id: str) -> set:
    return {s(p.get("name")) for p in _read_json(run / "plugins.json", [])
            if s(p.get("plugin_id")) == s(plugin_id) and s(p.get("name"))}


def _plugin_source(run: Path, plugin_id: str) -> str:
    for p in _read_json(run / "plugins.json", []):
        if s(p.get("plugin_id")) == s(plugin_id) and s(p.get("source")):
            return s(p.get("source"))
    return "VM"


def collect_findings(run_dir, text: str, kind: str, cve: str = "", plugin_id: str = "",
                     source: str = "VM") -> dict:
    """Merge one ``tenable_one_search_findings`` result.

    kind=cve    one search per CVE (the finding prints no CVE list): each non-FIXED finding
                becomes a vulnerable row carrying that CVE. The same finding from a second
                CVE search merges its CVE into the row instead of adding a duplicate.
    kind=enum   the detection-plugin enumeration: records every asset ID the plugin's
                finding names, in enumerated.json. No row is written here; the kit adds an
                empty-output row for an enumerated asset that no output window reached.
    kind=package one package-term search: a package row (Cloud) named by the finding.
    """
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    if kind == "enum" and not plugin_id:
        raise ValueError("kind=enum needs --plugin: the enumeration is per detection plugin")
    findings, meta = hexa.parse_findings(text)
    fixed = sum(1 for f in findings if f["state"].upper() == "FIXED")
    kept = [f for f in findings if f["state"].upper() != "FIXED" and f["asset_id"]]
    names = _plugin_names(run, plugin_id) if kind == "enum" else set()
    name_filter = "missing" if kind == "enum" and not names else "applied"
    if names:
        wanted = {n.lower() for n in names}
        kept = [f for f in kept if f["name"].lower() in wanted]

    if kind == "enum":
        path = run / "enumerated.json"
        enumerated = _read_json(path, {})
        ids = {s(x) for x in enumerated.get(plugin_id, [])}
        before = len(ids)
        ids.update(f["asset_id"] for f in kept)
        if len(ids) != before:
            enumerated[plugin_id] = sorted(ids)
            _write_json(path, enumerated)
        return {"kind": kind, "added": len(ids) - before, "fixed": fixed,
                "assets": len(ids), "more": meta["more"], "name_filter": name_filter}

    if kind == "cve" and not cve:
        raise ValueError("kind=cve needs --cve: the search is one CVE per call")

    path = run / "findings.jsonl"
    rows = _read_rows(path)
    index = {}
    for r in rows:
        if r.get("role") in ("vulnerable", "package"):
            index.setdefault((hexa.asset_key(r), s(r.get("plugin_name")),
                              s(r.get("role"))), r)
    added, changed = 0, False
    for f in kept:
        if kind == "cve":
            key = (f["asset_id"], f["name"], "vulnerable")
            row = index.get(key)
            if row is None:
                row = _row(f["asset_id"], plugin_id=f["plugin_id"], plugin_name=f["name"],
                           cves=[cve], role="vulnerable", state=f["state"], source=source)
                rows.append(row)
                index[key] = row
                added += 1
            elif cve and cve not in row["cves"]:
                row["cves"] = sorted(set(row["cves"]) | {cve})
                changed = True
        else:
            key = (f["asset_id"], f["name"], "package")
            if key in index:
                continue
            rows.append(_row(f["asset_id"], plugin_name=f["name"], role="package",
                             state=f["state"], source=source))
            index[key] = rows[-1]
            added += 1
    if changed:
        _write_rows(path, rows)
    elif added:
        _append_rows(path, rows[-added:])
    return {"kind": kind, "added": added, "fixed": fixed,
            "assets": len({hexa.asset_key(r) for r in rows}), "more": meta["more"]}


def collect_asset_info(run_dir, text: str) -> dict:
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    path = run / "asset-info.json"
    info = _read_json(path, {})
    parsed = hexa.parse_asset_info(text)
    added = 0
    for asset_id, entry in parsed.items():
        if not asset_id:
            continue
        if info.get(asset_id) != entry:
            info[asset_id] = entry
            added += 1
    if added:
        _write_json(path, info)
    return {"assets": len(parsed), "added": added}


def collect_scores(run_dir, text: str) -> dict:
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    path = run / "scores.json"
    scores = _read_json(path, {})
    assets, meta = hexa.parse_asset_search(text)
    added = 0
    for a in assets:
        if not a["asset_id"]:
            continue
        entry = {"aes": a["aes"], "acr": a["acr"], "name": a["name"]}
        if scores.get(a["asset_id"]) != entry:
            scores[a["asset_id"]] = entry
            added += 1
    if added:
        _write_json(path, scores)
    return {"assets": len(assets), "added": added, "more": meta["more"]}


def collect_signals(run_dir, text: str, signal: str, plugin_id: str = "") -> dict:
    """Merge a presence signal; keeps IDs and booleans, never plugin output."""
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    path = run / "signals.json"
    signals = _read_json(path, {})
    ids, meta = hexa.parse_asset_ids(text)
    ids = sorted({s(i) for i in ids if s(i)})
    added = 0
    for asset_id in ids:
        entry = signals.setdefault(asset_id, {})
        before = json.dumps(entry, sort_keys=True)
        if signal == "auth":
            current = {int(x) for x in entry.get("auth_plugins") or []}
            current.add(int(plugin_id))
            entry["auth_plugins"] = sorted(current)
        elif signal == "http":
            entry["http_service"] = True
        elif signal == "agent":
            entry["agent"] = True
        else:  # apa-high | apa-critical, critical never downgraded
            level = "critical" if signal == "apa-critical" else "high"
            if entry.get("apa_level") != "critical" or level == "critical":
                entry["apa_level"] = level
        if json.dumps(entry, sort_keys=True) != before:
            added += 1
    if added:
        _write_json(path, signals)
    return {"signal": signal, "plugin": s(plugin_id), "assets": len(ids),
            "added": added, "more": meta["more"]}


# --- assets ---------------------------------------------------------------

def _unpatched_map(rows: list[dict]) -> tuple[dict, dict]:
    """asset ID -> {True, False} and exact last-seen -> {True, False} from 19506 rows."""
    by_id: dict = {}
    by_seen: dict = {}
    for r in rows:
        if s(r.get("plugin_id")) != hexa.UNPATCHED_SCAN_PLUGIN:
            continue
        value = hexa.unpatched_flag(r.get("output") or "")
        if value is None:
            continue
        if s(r.get("asset_id")):
            by_id.setdefault(s(r["asset_id"]), set()).add(value)
        if s(r.get("last_seen")):
            by_seen.setdefault(s(r["last_seen"]), set()).add(value)
    return by_id, by_seen


def _unpatched(key: str, last_seen: str, by_id: dict, by_seen: dict):
    """The host's own 19506 row, else a row with the exact same Last Seen; neither wins
    unless it is unambiguous, so a disagreement is null."""
    own = by_id.get(key)
    if own:
        return next(iter(own)) if len(own) == 1 else None
    shared = by_seen.get(last_seen) if last_seen else None
    if shared:
        return next(iter(shared)) if len(shared) == 1 else None
    return None


def _empty_detection_rows(run: Path, rows: list[dict]) -> list[dict]:
    """Enumerated assets that no output window reached get an empty-output detection row."""
    enumerated = _read_json(run / "enumerated.json", {})
    info = _read_json(run / "asset-info.json", {})
    have = {(hexa.asset_key(r), s(r.get("plugin_id")))
            for r in rows if s(r.get("role")) == "detection"}
    new = []
    for plugin_id, ids in enumerated.items():
        names = sorted(_plugin_names(run, plugin_id))
        name = names[0] if names else ""
        source = _plugin_source(run, plugin_id)
        for asset_id in ids:
            if (s(asset_id), s(plugin_id)) in have:
                continue
            a = info.get(asset_id, {})
            new.append(_row(asset_id=asset_id, asset=a.get("name", ""),
                            ip=hexa.choose_ip(a.get("ips") or []), fqdn=a.get("fqdn", ""),
                            source=source, plugin_id=plugin_id, plugin_name=name,
                            role="detection", last_seen=a.get("last_seen", "")))
            have.add((s(asset_id), s(plugin_id)))
    return new


def build_assets(run_dir) -> dict:
    """Build assets.json from every collected file, appending the missing detection rows."""
    run = Path(run_dir)
    path = run / "findings.jsonl"
    rows = _read_rows(path)
    new_rows = _empty_detection_rows(run, rows)
    if new_rows:
        _append_rows(path, new_rows)
        rows += new_rows

    info = _read_json(run / "asset-info.json", {})
    scores = _read_json(run / "scores.json", {})
    signals = _read_json(run / "signals.json", {})
    previous = _read_json(run / "assets.json", {})
    by_id, by_seen = _unpatched_map(rows)

    assets: dict = {}
    for r in rows:
        key = hexa.asset_key(r)
        if not key:
            continue
        a = assets.setdefault(key, {"name": "", "ips": [], "fqdns": [], "last_seen": "",
                                    "os": "", "sensors": [], "aes": None, "acr": None,
                                    "apa_level": None, "auth_plugins": [],
                                    "http_service": None, "unpatched_scan": None,
                                    "owner_tag": None})
        source = s(r.get("source"))
        if source and source not in a["sensors"]:
            a["sensors"].append(source)
        if s(r.get("ip")) and r["ip"] not in a["ips"]:
            a["ips"].append(s(r["ip"]))
        if s(r.get("fqdn")) and r["fqdn"] not in a["fqdns"]:
            a["fqdns"].append(s(r["fqdn"]))

    for key, a in assets.items():
        entry = info.get(key) or {}
        score = scores.get(key) or {}
        a["name"] = s(entry.get("name")) or s(score.get("name")) or (a["name"] or "")
        if not a["name"]:
            a["name"] = next((s(r.get("asset")) for r in rows
                              if hexa.asset_key(r) == key and s(r.get("asset"))), "")
        a["os"] = s(entry.get("os"))
        a["last_seen"] = s(entry.get("last_seen")) or max(
            (s(r.get("last_seen")) for r in rows if hexa.asset_key(r) == key), default="")
        for ip in entry.get("ips") or []:
            if ip not in a["ips"]:
                a["ips"].append(ip)
        if entry.get("fqdn") and entry["fqdn"] not in a["fqdns"]:
            a["fqdns"].append(entry["fqdn"])

        a["aes"] = score.get("aes")
        a["acr"] = score.get("acr")

        signal = signals.get(key) or {}
        a["apa_level"] = signal.get("apa_level")
        a["auth_plugins"] = sorted(int(x) for x in signal.get("auth_plugins") or [])
        a["http_service"] = True if signal.get("http_service") else None
        if signal.get("agent") is True and "agent" not in a["sensors"]:
            a["sensors"].append("agent")
        elif entry.get("agent") is True and "agent" not in a["sensors"]:
            a["sensors"].append("agent")
        a["unpatched_scan"] = _unpatched(key, a["last_seen"], by_id, by_seen)
        old = previous.get(key) if isinstance(previous, dict) else None
        a["owner_tag"] = old.get("owner_tag") if isinstance(old, dict) else None

    _write_json(run / "assets.json", assets)
    return {
        "assets": len(assets),
        "detection_rows": len(new_rows),
        "auth": sum(1 for a in assets.values() if a["auth_plugins"]),
        "unpatched": sum(1 for a in assets.values() if a["unpatched_scan"] is not None),
        "critical": sum(1 for a in assets.values() if a["apa_level"] == "critical"),
        "high": sum(1 for a in assets.values() if a["apa_level"] == "high"),
    }


# --- CLI ------------------------------------------------------------------

# --- summary lines --------------------------------------------------------

def format_outputs(added: int, text: str) -> str:
    return "added=%d more_outputs=%s limited=%s" % (
        added, "yes" if hexa.has_more_outputs(text) else "no",
        "yes" if hexa.has_limited_findings(text) else "no")


def format_findings(got: dict) -> str:
    parts = ["kind=%s" % got["kind"], "added=%d" % got["added"], "fixed=%d" % got["fixed"],
             "assets=%d" % got["assets"], "more=%s" % ("yes" if got["more"] else "no")]
    if got.get("name_filter"):
        parts.append("name_filter=%s" % got["name_filter"])
    return " ".join(parts)


def format_asset_info(got: dict) -> str:
    return "assets=%d added=%d" % (got["assets"], got["added"])


def format_scores(got: dict) -> str:
    return "assets=%d added=%d more=%s" % (got["assets"], got["added"],
                                           "yes" if got["more"] else "no")


def format_signals(got: dict) -> str:
    parts = ["signal=%s" % got["signal"]]
    if got["plugin"]:
        parts.append("plugin=%s" % got["plugin"])
    parts += ["assets=%d" % got["assets"], "added=%d" % got["added"],
              "more=%s" % ("yes" if got["more"] else "no")]
    return " ".join(parts)


def _auth_id(value: str) -> str:
    if s(value) not in hexa.AUTH_PLUGIN_IDS:
        raise argparse.ArgumentTypeError("%s is not a known authentication plugin ID" % value)
    return s(value)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="exposure_kit.collect")
    sub = p.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("outputs", help="append plugin outputs read from stdin")
    o.add_argument("run")
    o.add_argument("--plugin", required=True)
    o.add_argument("--role", required=True, choices=ROLES)
    o.add_argument("--source", default="VM", choices=SOURCES)
    g = sub.add_parser("plugins", help="merge plugins_search_plugins hits read from stdin")
    g.add_argument("run")
    f = sub.add_parser("findings", help="merge tenable_one_search_findings results")
    f.add_argument("run")
    f.add_argument("--kind", required=True, choices=KINDS)
    f.add_argument("--cve", default="", help="the one CVE this search filtered on")
    f.add_argument("--plugin", default="", help="the detection plugin this enumeration searched")
    f.add_argument("--source", default="VM", choices=SOURCES)
    i = sub.add_parser("asset-info", help="merge workbenches_get_asset_info results")
    i.add_argument("run")
    sc = sub.add_parser("scores", help="merge tenable_one_search_assets AES/ACR results")
    sc.add_argument("run")
    si = sub.add_parser("signals", help="merge an asset presence signal (IDs only)")
    si.add_argument("run")
    si.add_argument("--auth", type=_auth_id, help="record this authentication plugin's presence")
    si.add_argument("--http", action="store_true", help="plugin 10107 is present")
    si.add_argument("--agent", action="store_true", help="a Nessus Agent covers the asset")
    si.add_argument("--apa-high", action="store_true", help="high attack path present")
    si.add_argument("--apa-critical", action="store_true", help="critical attack path present")
    a = sub.add_parser("assets", help="build assets.json from everything collected")
    a.add_argument("run")
    st = sub.add_parser("start", help="create the run folder and stamp its start time")
    st.add_argument("run")
    ing = sub.add_parser("ingest", help="merge every new Hexa result from the session transcript")
    ing.add_argument("run")
    ing.add_argument("--rules", required=True,
                     help="the skill's rules module, e.g. log4shell.rules")
    ing.add_argument("--transcript", action="append", default=[],
                     help="a session transcript (.jsonl); default: find it")
    ing.add_argument("--projects", default="",
                     help="where to look for transcripts (default ~/.claude/projects)")
    args = p.parse_args(argv)

    if args.cmd in ("start", "ingest"):
        return _run_ingest_cmd(args)
    text = hexa.unwrap_result(sys.stdin.read())

    if args.cmd == "outputs":
        added = append_outputs(args.run, args.plugin, args.role, text, args.source)
        print(format_outputs(added, text))
    elif args.cmd == "plugins":
        print("added=%d" % merge_plugins(args.run, text))
    elif args.cmd == "findings":
        try:
            got = collect_findings(args.run, text, args.kind, args.cve, args.plugin, args.source)
        except ValueError as e:
            print("collect: %s" % e, file=sys.stderr)
            return 2
        print(format_findings(got))
    elif args.cmd == "asset-info":
        print(format_asset_info(collect_asset_info(args.run, text)))
    elif args.cmd == "scores":
        print(format_scores(collect_scores(args.run, text)))
    elif args.cmd == "signals":
        chosen = [name for name, on in (("auth", args.auth), ("http", args.http),
                                        ("agent", args.agent),
                                        ("apa-high", args.apa_high),
                                        ("apa-critical", args.apa_critical)) if on]
        if len(chosen) != 1:
            print("collect: pass exactly one signal flag (%s)" % ", ".join(SIGNALS),
                  file=sys.stderr)
            return 2
        print(format_signals(collect_signals(args.run, text, chosen[0], args.auth or "")))
    else:
        got = build_assets(args.run)
        print("assets=%d detection_rows=%d auth=%d unpatched=%d critical=%d high=%d"
              % (got["assets"], got["detection_rows"], got["auth"], got["unpatched"],
                 got["critical"], got["high"]))
    return 0


def _run_ingest_cmd(args) -> int:
    import importlib

    from . import ingest

    if args.cmd == "start":
        started = ingest.start_run(args.run)
        print("run=%s started_at=%s" % (Path(args.run).expanduser().resolve(), started))
        return 0
    try:
        rules = importlib.import_module(args.rules)
    except ImportError as e:
        print("collect: cannot import rules module %s: %s" % (args.rules, e), file=sys.stderr)
        return 2
    run = Path(args.run).expanduser()
    transcripts = [Path(t).expanduser() for t in args.transcript] or \
        ingest.find_transcripts(run, args.projects or None)
    if not transcripts:
        print("collect: no session transcript ran `collect start` on %s; pass --transcript"
              % run, file=sys.stderr)
        return 2
    if len(transcripts) > 1:
        print("collect: more than one session ran `collect start` on %s; pass --transcript "
              "with this session's file:\n  %s" % (run, "\n  ".join(map(str, transcripts))),
              file=sys.stderr)
        return 2
    try:
        got = ingest.ingest(run, transcripts, getattr(rules, "COMPONENTS", []))
    except ValueError as e:
        print("collect: %s" % e, file=sys.stderr)
        return 2
    for line in got["lines"]:
        print(line)
    print("ingested=%d seen=%d unrouted=%d errors=%d transcripts=%d"
          % (got["ingested"], got["seen"], got["unrouted"], got["errors"], len(transcripts)))
    return 0

if __name__ == "__main__":
    sys.exit(main())

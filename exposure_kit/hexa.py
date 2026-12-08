"""Parsers for the text the Tenable Hexa AI MCP tools return."""
from __future__ import annotations

import ipaddress
import json
import re

from .model import s

AGE_WINDOWS = (1, 7, 14, 30, 90, 180, 365)
HOST_CAP = 10
TRUNCATED = "... (truncated)"
EXCLUDED_IPS = ("127.0.0.0/8", "169.254.0.0/16", "172.17.0.1/32", "192.168.122.1/32")

SUCCESS_IDS = {141118, 110095, 97993, 12634, 22869, 10394, 10400, 20811, 24269}
FAILURE_IDS = {104410, 110385, 21745, 117885, 24786, 10428, 26917}
AUTH_PLUGIN_IDS = {str(i) for i in SUCCESS_IDS | FAILURE_IDS}

# Plugin 19506 output can hold the scan account name; only one line may be kept.
UNPATCHED_SCAN_PLUGIN = "19506"
_UNPATCHED_LINE = re.compile(
    r"^[ \t]*(Scan for Unpatched Vulnerabilities[ \t]*:[ \t]*(?:yes|no))[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)

_EXCLUDED_NETS = tuple(ipaddress.ip_network(n) for n in EXCLUDED_IPS)

_LABEL = re.compile(r"(?<![A-Za-z])(Hostname|Asset ID|IPv4|IPv6|First Seen|Last Seen):")
_OUTPUT_HEADER = re.compile(r"^[ \t]*Output[ \t]+\d+:[ \t]*$")
_PLUGIN_OUTPUT = re.compile(r"^[ \t]*Plugin Output:(.*)$")
_HOST_LINE = re.compile(r"(?<![A-Za-z])(Hostname|Asset ID|IPv4):")
_MORE_LINE = re.compile(r"^[ \t]*\.\.\. and \d+ more outputs?[ \t]*$")
_LIMITED_LINE = re.compile(r"^[ \t]*\.\.\. limited to the first \d+ findings?[ \t]*$",
                           re.IGNORECASE)
_HIT = re.compile(r"^[ \t]*Plugin[ \t]+(\d+):[ \t]*(.*)$")
_HIT_FIELD = re.compile(r"^[ \t]*[-*]?[ \t]*(Family|Sensor|Scan Type|Published|Supported Sensors):[ \t]*(.*)$")

_PAGE = re.compile(r"^Found (\d+) (findings|assets) \(total: (\d+), offset: (\d+), limit: (\d+)\)")
_LIST_ITEM = re.compile(r"^[ \t]*-[ \t]*ID:[ \t]*(\S+)[ \t]*$")
_FIELD_SEP = re.compile(r"[ \t]*\|[ \t]*")
_FILENAME_VERSION = re.compile(r"[-_]v?(\d+(?:\.\d+)+)(?=[-_.]|$)")
ARCHIVE_SUFFIXES = (".jar", ".war", ".ear", ".zip", ".tar.gz", ".tgz")


def unwrap_result(text: str) -> str:
    """The text inside an MCP result envelope ``{"result": "..."}``, else the text as given.

    The Hexa tools reach the agent as a JSON object with a single ``result`` string; a
    pasted result can therefore arrive either wrapped or plain. Unwrapping twice is a no-op.
    """
    t = (text or "").strip()
    if t.startswith("{") and '"result"' in t[:200]:
        try:
            data = json.loads(t)
        except ValueError:
            return text
        if isinstance(data, dict) and isinstance(data.get("result"), str):
            return data["result"]
    return text or ""


def _split_list(value: str) -> list[str]:
    return [p for p in (s(x) for x in value.split(",")) if p]


def looks_like_fqdn(name: str) -> bool:
    """A hostname whose last label is alphabetic and not ``localdomain``; an IP is not one."""
    value = s(name)
    if not value or "." not in value:
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    last = value.rsplit(".", 1)[1]
    return last.isalpha() and last.lower() != "localdomain"


def parse_host_line(line: str) -> dict:
    """Split a host line on its label names, never on commas (IP lists contain commas)."""
    found: dict[str, str] = {}
    matches = list(_LABEL.finditer(line))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(line)
        found.setdefault(m.group(1), s(line[m.end():end]).rstrip(",").strip())
    asset = found.get("Hostname", "")
    return {
        "asset": asset,
        "asset_id": found.get("Asset ID", ""),
        "ips": _split_list(found.get("IPv4", "")),
        "ipv6": _split_list(found.get("IPv6", "")),
        "first_seen": found.get("First Seen", ""),
        "last_seen": found.get("Last Seen", ""),
        "fqdn": asset if looks_like_fqdn(asset) else "",
    }


def choose_ip(ips: list[str]) -> str:
    """First IPv4 outside the excluded ranges; the first IPv4 if all are excluded; else ''."""
    v4 = []
    for ip in ips:
        try:
            addr = ipaddress.IPv4Address(s(ip))
        except ValueError:
            continue
        v4.append(addr)
    for addr in v4:
        if not any(addr in net for net in _EXCLUDED_NETS):
            return str(addr)
    return str(v4[0]) if v4 else ""


def _strip_trailer(body: str) -> str:
    """Remove the call-level trailers (``... and N more outputs`` and
    ``... limited to the first N findings``) from the end of the last output.

    Left attached, the marker makes the last output differ from the same host's output in
    another result, so dedupe misses it. A trailing ``... (truncated)`` stays: it marks the
    output itself, and ``is_truncated`` reads it.
    """
    lines = body.rstrip().splitlines()
    while lines and (_MORE_LINE.match(lines[-1]) or _LIMITED_LINE.match(lines[-1])):
        lines.pop()
        while lines and not lines[-1].strip():
            lines.pop()
    return "\n".join(lines)


def split_outputs(text: str) -> list[tuple[list[dict], str]]:
    """One (hosts, raw plugin output) entry per ``Output N:`` block."""
    text = unwrap_result(text)
    blocks: list[list[str]] = []
    for line in (text or "").splitlines(keepends=True):
        if _OUTPUT_HEADER.match(line.rstrip("\r\n")):
            blocks.append([])
        elif blocks:
            blocks[-1].append(line)
    result = []
    for lines in blocks:
        hosts: list[dict] = []
        body: list[str] = []
        in_output = False
        for line in lines:
            if in_output:
                body.append(line)
                continue
            m = _PLUGIN_OUTPUT.match(line.rstrip("\r\n"))
            if m:
                in_output = True
                rest = m.group(1).strip()
                if rest:
                    body.append(rest + "\n")
            elif _HOST_LINE.search(line):
                hosts.append(parse_host_line(line))
        result.append((hosts, "".join(body)))
    if result:
        hosts, body = result[-1]
        result[-1] = (hosts, _strip_trailer(body))
    return [(h, b.rstrip("\r\n")) for h, b in result]


def has_more_outputs(text: str) -> bool:
    """True when the call was capped: ``... and N more outputs`` or
    ``... limited to the first N findings``. Either way, repeat with age windows."""
    text = unwrap_result(text)
    return any(rx.search(line) for line in (text or "").splitlines()
               for rx in (_MORE_LINE, _LIMITED_LINE))


def has_limited_findings(text: str) -> bool:
    return any(_LIMITED_LINE.match(line) for line in unwrap_result(text).splitlines())


def is_truncated(output: str) -> bool:
    lines = [l.strip() for l in (output or "").splitlines() if l.strip()]
    return bool(lines) and lines[-1] == TRUNCATED


def _iso_date(value: str) -> str:
    m = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4})", value)
    if not m:
        return value
    return "%s-%02d-%02d" % (m.group(3), int(m.group(1)), int(m.group(2)))


def parse_plugin_search(text: str) -> list[dict]:
    """Parse ``plugins_search_plugins`` hits; one entry per hit (one per sensor)."""
    text = unwrap_result(text)
    hits: list[dict] = []
    cur: dict | None = None
    for line in (text or "").splitlines():
        h = _HIT.match(line)
        if h:
            cur = {"plugin_id": h.group(1), "name": s(h.group(2)), "family": "",
                   "scan_type": "", "sensor": "", "published": "", "_supported": ""}
            hits.append(cur)
            continue
        f = _HIT_FIELD.match(line)
        if f and cur is not None:
            key, value = f.group(1), s(f.group(2))
            slot = {"Family": "family", "Sensor": "sensor", "Scan Type": "scan_type",
                    "Published": "published", "Supported Sensors": "_supported"}[key]
            if not cur[slot]:
                cur[slot] = _iso_date(value) if key == "Published" else value
    for hit in hits:
        supported = hit.pop("_supported")
        if not hit["sensor"]:
            hit["sensor"] = supported
    return hits


def source_for_sensor(sensor: str) -> str:
    v = s(sensor).lower()
    if v in ("nessus", "nessus_agent", "continuous_assessment"):
        return "VM"
    if v == "tenable_was":
        return "WAS"
    if any(t in v for t in ("cloud", "consec", "container")):
        return "Cloud"
    return "VM"


def redact_unpatched_scan(output: str) -> str:
    """Only the ``Scan for Unpatched Vulnerabilities : yes|no`` line, stripped; else ''."""
    m = _UNPATCHED_LINE.search(output or "")
    return m.group(1).strip() if m else ""


def has_identity(row: dict) -> bool:
    """True when a row names its asset by asset ID, name or IP."""
    return any(s(row.get(k)) for k in ("asset_id", "asset", "ip"))


# --- search results -------------------------------------------------------

def _page_meta(text: str) -> dict:
    """``Found N findings (total: T, offset: O, limit: L)`` -> the parsed counts.

    ``more`` is True when the page came back short of the total, so the caller pages on.
    """
    m = _PAGE.match(text.strip())
    if not m:
        return {"kind": "", "found": 0, "total": 0, "offset": 0, "limit": 0, "more": False}
    found, kind, total, offset, limit = m.groups()
    total, offset, limit = int(total), int(offset), int(limit)
    return {"kind": kind.lower(), "found": int(found), "total": total, "offset": offset,
            "limit": limit, "more": offset + int(found) < total}


def _entries(text: str) -> list[dict]:
    """One dict per ``- ID:`` list item, its labeled fields merged across `` | `` chunks."""
    text = unwrap_result(text)
    entries: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        head = _LIST_ITEM.match(line)
        if head:
            current = {"id": head.group(1), "_labels": {}}
            entries.append(current)
            continue
        if current is None or not line.strip():
            continue
        for chunk in _FIELD_SEP.split(line.strip()):
            if ":" not in chunk:
                continue
            label, value = chunk.split(":", 1)
            key = s(label).lower()
            if key:
                current["_labels"].setdefault(key, s(value))
    return entries


def _as_int_or_none(value: str):
    try:
        return int(s(value))
    except (TypeError, ValueError):
        return None


def parse_findings(text: str) -> tuple[list[dict], dict]:
    """(findings, page meta) from ``tenable_one_search_findings``.

    Each finding carries its own identity and state: ``finding_id``, ``name``,
    ``asset_id``, ``state`` and ``severity``. A renderer that also prints ``Cves``,
    ``Detection ID`` or ``Source`` is read too, but the tool does not print them today, so
    a caller must supply the query's CVE or plugin ID; the parser never guesses one.
    """
    text = unwrap_result(text)
    out = []
    for e in _entries(text):
        labels = e["_labels"]
        cves = [c for c in re.split(r"[,\s]+", labels.get("cves", "")) if c]
        plugin = labels.get("detection id") or labels.get("plugin id") or ""
        out.append({
            "finding_id": e["id"],
            "name": labels.get("name", ""),
            "asset_id": "" if labels.get("asset id", "").upper() == "N/A"
            else labels.get("asset id", ""),
            "state": labels.get("state", ""),
            "severity": labels.get("severity", ""),
            "cves": cves,
            "plugin_id": plugin,
            "source": labels.get("source", "") or labels.get("product", ""),
        })
    return out, _page_meta(text)


def parse_asset_search(text: str) -> tuple[list[dict], dict]:
    """(assets, page meta) from ``tenable_one_search_assets``.

    Each asset carries ``id``, ``name``, ``class``, ``aes`` and ``acr`` (an int or None);
    ``apa_asset_*_paths_count`` is read when the renderer prints it.
    """
    text = unwrap_result(text)
    out = []
    for e in _entries(text):
        labels = e["_labels"]
        out.append({
            "asset_id": e["id"],
            "name": labels.get("name", ""),
            "class": labels.get("class", ""),
            "aes": _as_int_or_none(labels.get("aes")),
            "acr": _as_int_or_none(labels.get("acr")),
            "apa_high": _as_int_or_none(labels.get("apa_asset_high_paths_count")),
            "apa_critical": _as_int_or_none(labels.get("apa_asset_critical_paths_count")),
        })
    return out, _page_meta(text)


def parse_asset_ids(text: str) -> tuple[list[str], dict]:
    """Asset IDs from an asset search (its ``- ID``) or a finding search (its ``Asset ID``).

    A ``FIXED`` finding is not evidence that the plugin or signal is present now.
    """
    text = unwrap_result(text)
    meta = _page_meta(text)
    if meta.get("kind") == "assets":
        return [a["asset_id"] for a in parse_asset_search(text)[0]], meta
    ids = [f["asset_id"] for f in parse_findings(text)[0]
           if f["asset_id"] and f["state"].upper() != "FIXED"]
    return ids, meta


# --- asset information ----------------------------------------------------

_INFO_ASSET = re.compile(r"^Asset Information:[ \t]*(.*)$")
_INFO_FIELD = re.compile(
    r"^(Hostnames|IPv4 Addresses|IPv6 Addresses|FQDN|Operating System|MAC Addresses|"
    r"NetBIOS Name|System Type|Agent|Nessus Agent)[ \t]*:[ \t]*(.*)$")
_INFO_SCAN = re.compile(r"^Scan Information:[ \t]*$")
_INFO_SCAN_FIELD = re.compile(r"^[ \t]+(First Seen|Last Seen|Last Authenticated Scan)[ \t]*:[ \t]*(.*)$")


def _na(value: str) -> str:
    return "" if s(value).upper() == "N/A" else s(value)


def _agent_flag(value: str):
    v = s(value).lower()
    if not v or v == "n/a":
        return None
    if v in ("no", "false", "none"):
        return False
    return True  # "yes", an agent ID or a version


def parse_asset_info(text: str) -> dict:
    """``workbenches_get_asset_info`` results -> ``{asset_id: {...}}``.

    The last-seen time is the one under ``Scan Information``, never ``Last Authenticated
    Scan``: hosts scanned by the same job share it exactly, which is what the 19506
    ``unpatched_scan`` rule matches on. ``agent`` is None when the text does not say.
    """
    text = unwrap_result(text)
    assets: dict = {}
    cur: dict | None = None
    in_scan = False
    for line in text.splitlines():
        head = _INFO_ASSET.match(line)
        if head:
            asset_id = s(head.group(1))
            cur = {"asset_id": asset_id, "name": "", "netbios": "", "ips": [], "fqdn": "",
                   "os": "", "last_seen": "", "agent": None}
            assets[asset_id] = cur
            in_scan = False
            continue
        if cur is None:
            continue
        if _INFO_SCAN.match(line):
            in_scan = True
            continue
        field = _INFO_FIELD.match(line)
        if field:
            in_scan = False
            key, value = field.group(1), s(field.group(2))
            if key == "Hostnames":
                cur["name"] = s(value.split(",")[0])
            elif key == "IPv4 Addresses":
                cur["ips"] = _split_list(_na(value))
            elif key == "FQDN":
                cur["fqdn"] = _na(value)
            elif key == "Operating System":
                cur["os"] = _na(value)
            elif key == "NetBIOS Name":
                cur["netbios"] = _na(value)
            elif key in ("Agent", "Nessus Agent"):
                cur["agent"] = _agent_flag(value)
            continue
        if in_scan:
            scan = _INFO_SCAN_FIELD.match(line)
            if scan and scan.group(1) == "Last Seen":
                cur["last_seen"] = s(scan.group(2))
    for cur in assets.values():
        if not cur["fqdn"] and looks_like_fqdn(cur["name"]):
            cur["fqdn"] = cur["name"]
        if not cur["name"]:
            cur["name"] = cur["netbios"]
    return assets


def unpatched_flag(output: str):
    """True/False from a redacted 19506 line (``... : yes|no``), else None."""
    v = redact_unpatched_scan(output)
    if v.lower().endswith(": yes"):
        return True
    if v.lower().endswith(": no"):
        return False
    return None


def version_from_filename(path: str, name_terms=None) -> str:
    """The version in an archive's filename: ``log4j-core-2.25.3.jar`` -> ``2.25.3``.

    A truncated plugin output can lose the ``Version`` line. The jar name stays, so the
    rules template reads it when the line is missing. Only archive-like names are read, and
    at least two numeric components are required. Pass ``name_terms`` (the component's
    artifact names) so an unrelated jar listed by the plugin never borrows a version: an
    unrecognised name yields "", and the install stays unknown rather than safe.
    """
    name = s(path).replace("\\", "/").rsplit("/", 1)[-1]
    terms = tuple(s(t).lower() for t in (name_terms or ()) if s(t))
    if terms and not any(t in name.lower() for t in terms):
        return ""
    lower = name.lower()
    for suffix in ARCHIVE_SUFFIXES:
        if lower.endswith(suffix):
            stem = name[: -len(suffix)]
            break
    else:
        return ""
    found = _FILENAME_VERSION.findall(stem)
    return found[-1] if found else ""


def release_line(version: str) -> str:
    """The major line of a version string: ``2.25.3`` -> ``2``; ``unknown`` -> ``''``."""
    m = re.match(r"[ \t]*v?(\d+)", s(version))
    return m.group(1) if m else ""


def finding_applies(row: dict, version: str, cve_lines=None) -> bool:
    """Whether a CVE finding can apply to an install on this version's release line.

    False only when the row lists CVEs and every one is declared, in ``cve_lines``
    (CVE -> release lines it affects), to affect other lines. No version, no CVE list, or a
    CVE missing from the map keeps the finding: unknown never counts as safe.
    """
    if not isinstance(row, dict):
        return True
    cves = [s(c) for c in (row.get("cves") or []) if s(c)]
    if not cves or not cve_lines:
        return True
    line = release_line(version)
    if not line:
        return True
    if any(c not in cve_lines for c in cves):
        return True
    return any(line in [s(x) for x in cve_lines[c]] for c in cves)


def asset_key(row: dict) -> str:
    """Asset ID, else ``lower(asset or fqdn)|ip`` when a name or IP exists, else the url."""
    asset_id = s(row.get("asset_id"))
    if asset_id:
        return asset_id
    name = (s(row.get("asset")) or s(row.get("fqdn"))).lower()
    ip = s(row.get("ip"))
    if name or ip:
        return "%s|%s" % (name, ip)
    return s(row.get("url"))

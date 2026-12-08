"""Render a run folder into the offline outputs every kit-built skill ships.

render(run_dir, rules) assesses the run (assess.py), builds the plan (plan.py) and writes into
the run folder: exposure-plan.json for agents; report.html, report.pdf and report.csv for
people, with the same detail; and handoffs/auth-followup.txt when credentials failed. No
network calls: the HTML embeds its font and images, and the PDF comes from local Chrome.

Ported from the PHP2Shell skill's render.py, made component-neutral; find_chrome, write_pdf
and csv_cell take the Java4Shell skill's handling where it is more robust.
"""
from __future__ import annotations

import argparse
import base64
import csv
import html
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from string import Template

from . import assess
from . import plan as planner
from .owners import load_owners, remembered_owners

ASSETS = Path(__file__).resolve().parent.parent / "assets"
BUCKETS = planner.BUCKETS + ("VERIFY",)
AUTH_TARGET = "auth-failure-analyzer"
CSV_COLUMNS = [
    "rank", "bucket", "asset_id", "hostname", "fqdn", "ip", "url", "component", "owner",
    "owner_source", "action", "fix_target", "reason", "verdict", "verdict_label",
    "verdict_detail", "rule", "confidence", "version", "package", "path", "port",
    "source_plugin", "internet_facing", "serves_requests", "possible_compromise", "stale",
    "output_truncated", "credential_state", "unpatched_scan", "unowned", "eol", "aes", "acr",
    "apa_level", "last_seen", "evidence_type", "evidence_source", "evidence_reference",
    "evidence_url", "evidence_observed", "evidence_expected", "evidence_fetched_at",
    "evidence_more", "next_step", "key", "interim_mitigations", "plugins_should_stop",
    "compromise_note"]
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")

# Swatches follow Tenable's severity palette (critical, high, medium); the rest are
# cyberagents-exchange-website tokens (accent, text-secondary, MCP blue, bg-tertiary).
CRITICAL, HIGH, MEDIUM, ACCENT = "#91243E", "#DD4B50", "#F18C43", "#E7FF00"
GREY, BLUE, MUTED = "#969696", "#4EA5FF", "#44494B"
VERDICT_COLORS = {"eol": CRITICAL, "no-vendor-fix": CRITICAL, "vulnerable": HIGH,
                  "mitigated": MEDIUM, "conflict": ACCENT, "unknown": GREY,
                  "likely-patched": GREY, "patched": BLUE, "not-affected": MUTED}
BUCKET_COLORS = {"FIRST": CRITICAL, "NEXT": HIGH, "SOON": MEDIUM, "VERIFY": ACCENT}
BUCKET_LABELS = {"FIRST": "Fix FIRST", "NEXT": "Fix NEXT", "SOON": "Fix SOON",
                 "VERIFY": "Verify first"}
CREDENTIAL_LABELS = {"credentialed": "Credentialed", "not-credentialed": "Not credentialed",
                     "failed": "Credentials failed", "not-applicable": "Not applicable"}
SOURCE_LABELS = {"tenable-hexa": "Tenable Hexa AI MCP", "tenable-faq": "Tenable Research FAQ",
                 "osv": "OSV", "redhat": "Red Hat", "alpine": "Alpine secdb"}
EVIDENCE_LABELS = {"tenable-plugin": "Tenable plugin", "vendor-feed": "Vendor feed",
                   "upstream-version": "Upstream release", "credential": "Credentials",
                   "absence": "No matching plugin"}
YES = {True: "yes", False: "no"}
TRUNCATED = ("The plugin output the skill read lists the first installs only; "
             "more may exist on this host.")
PLAN_COLUMNS = ("Rank", "Bucket", "Asset", "Component", "Owner", "Action", "Fix target",
                "Reason", "Flags", "Credentials", "ACR / AES / Attack path")
VERIFY_COLUMNS = ("Asset", "Component", "Owner", "Reason", "Next step", "Credentials",
                  "ACR / AES / Attack path")


# --- text helpers ---

def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def link(url, text=None) -> str:
    """An anchor for http(s) URLs only; anything else is shown as text."""
    label = esc(text if text is not None else url)
    if str(url or "").lower().startswith(("https://", "http://")):
        return '<a href="%s">%s</a>' % (esc(url), label)
    return label


def dash(value) -> str:
    text = esc(value)
    return text if text else '<span class="muted">–</span>'


def _num(value) -> str:
    if value is None:
        return "–"
    return str(value) if isinstance(value, int) else "%g" % value


def _entries(plan: dict) -> list:
    return plan["items"] + plan["verify_first"]


def _names(plan: dict) -> dict:
    return {c["id"]: c["name"] or c["id"] for c in plan["components"]}


def _components(e: dict, names: dict) -> str:
    seen = dict.fromkeys(names.get(i["component"], i["component"]) for i in e["installs"])
    return "".join('<span class="sub">%s</span>' % esc(n) if k else esc(n)
                   for k, n in enumerate(x for x in seen if x)) or dash("")


def _owner(e: dict) -> str:
    source = e["owner_source"]
    if source == "unassigned":
        return '<span class="muted">No named owner</span>'
    label = "owner file" if source == "owner-file" else "Tenable tag " + source[4:]
    return '%s<span class="sub">%s</span>' % (esc(e["owner"]), esc(label))


def _asset(e: dict) -> str:
    name = e["hostname"] or e["url"] or e["key"]
    subs = [x for x in (e["fqdn"] if e["fqdn"] != name else "", e["ip"],
                        e["url"] if e["url"] != name else "") if x]
    return '<b class="host">%s</b>%s' % (esc(name), "".join(
        '<span class="sub">%s</span>' % esc(x) for x in subs))


def _scores(e: dict) -> str:
    c = e["context"]
    path = '<span class="sub">%s attack path</span>' % esc(c["apa_level"]) if c["apa_level"] else ""
    return "ACR %s · AES %s%s" % (esc(_num(c["acr"])), esc(_num(c["aes"])), path)


def _chip(text, color=GREY) -> str:
    return '<span class="chip" style="--c:%s">%s</span>' % (color, esc(text))


def _flags(e: dict) -> str:
    f = e["flags"]
    return "".join([
        _chip("internet-facing", CRITICAL) if f["internet_facing"] else "",
        _chip("serves requests", MEDIUM) if f["serves_requests"] else _chip("no sign it serves requests"),
        _chip("possible compromise", CRITICAL) if f["possible_compromise"] else "",
        _chip("end of life", CRITICAL) if f["eol"] else "",
        _chip("unowned", ACCENT) if f["unowned"] else "",
        _chip("stale") if f["stale"] else "",
        _chip("output truncated", ACCENT) if f["output_truncated"] else ""])


def _swatch(text, color) -> str:
    return '<span class="status" style="--c:%s"><span class="swatch"></span>%s</span>' % (
        color, esc(text))


# --- detail view ---

def _notes(e: dict) -> str:
    notes = []
    if e["compromise_note"]:
        notes.append(("alert", esc(e["compromise_note"])))
    if e["flags"]["output_truncated"]:
        notes.append(("", TRUNCATED))
    if e["flags"]["stale"]:
        notes.append(("", "Last seen %s, more than %d days ago: confirm the host still exists."
                      % (esc(e["context"]["last_seen"]), planner.STALE_DAYS)))
    return "".join('<p class="note %s">%s</p>' % n for n in notes)


def _facts(e: dict) -> str:
    f, c = e["flags"], e["context"]
    facts = [("Key", e["key"]), ("Asset ID", e["asset_id"]), ("Hostname", e["hostname"]),
             ("FQDN", e["fqdn"]), ("IP", e["ip"]), ("URL", e["url"]),
             ("Owner", e["owner"]), ("Owner source", e["owner_source"]),
             ("Bucket", BUCKET_LABELS[e["bucket"]]), ("Rank", e["rank"]),
             ("Action", e["action"]), ("Fix target", e["fix_target"]), ("Reason", e["reason"]),
             ("Next step", e.get("next_step")),
             ("Credentials", CREDENTIAL_LABELS[f["credential_state"]]),
             ("Scan for Unpatched Vulnerabilities", YES.get(f["unpatched_scan"], "unknown")),
             ("Internet-facing", YES[f["internet_facing"]]),
             ("Serves requests", YES[f["serves_requests"]]),
             ("Possible compromise", YES[f["possible_compromise"]]),
             ("End of life", YES[f["eol"]]), ("Stale", YES[f["stale"]]),
             ("Output truncated", YES[f["output_truncated"]]),
             ("ACR", _num(c["acr"])), ("AES", _num(c["aes"])),
             ("Attack path", c["apa_level"] or "–"), ("Last seen", c["last_seen"])]
    return '<dl class="facts">%s</dl>' % "".join(
        "<div><dt>%s</dt><dd>%s</dd></div>" % (esc(k), dash(v)) for k, v in facts
        if not (k == "Next step" and v is None))


def _evidence(ev: list) -> str:
    rows = "".join(
        '<tr><td data-label="Type">%s</td><td data-label="Source">%s</td>'
        '<td data-label="Reference">%s</td><td data-label="Observed">%s</td>'
        '<td data-label="Expected">%s</td><td data-label="Fetched">%s</td></tr>'
        % (esc(EVIDENCE_LABELS.get(x["type"], x["type"])), esc(x["source"]),
           link(x["url"], x["reference_id"]) if x["url"] else dash(x["reference_id"]),
           dash(x["observed"]), dash(x["expected"]), dash(x["fetched_at"])) for x in ev)
    return ('<table class="cards evidence"><thead><tr><th>Type</th><th>Source</th>'
            '<th>Reference</th><th>Observed</th><th>Expected</th><th>Fetched</th></tr></thead>'
            "<tbody>%s</tbody></table>" % rows) if ev else '<p class="muted">No evidence.</p>'


def _install(i: dict, names: dict) -> str:
    parts = [("Component", names.get(i["component"], i["component"])), ("Version", i["version"]),
             ("Package", i["package"]), ("Path", i["path"]), ("Port", i["port"]),
             ("Plugin", i["source_plugin"]), ("Rule", i["rule"]), ("Confidence", i["confidence"])]
    meta = "".join('<span><em>%s</em> %s</span>' % (k, dash(v)) for k, v in parts)
    detail = '<p class="note">%s</p>' % esc(i["verdict_detail"]) if i["verdict_detail"] else ""
    return ('<div class="install"><p class="install-head">%s<code>%s</code></p>'
            '<p class="install-meta">%s</p>%s%s</div>'
            % (_swatch(i["verdict_label"], VERDICT_COLORS.get(i["verdict"], GREY)),
               esc(i["verdict"]), meta, detail, _evidence(i["evidence"])))


def _verification(e: dict) -> str:
    ids = e["verification"]["plugins_should_stop"]
    urls = {x["reference_id"]: x["url"] for i in e["installs"] for x in i["evidence"]
            if x["type"] == "tenable-plugin"}
    text = "Rescan after the %s" % ("next step" if e["bucket"] == "VERIFY" else "fix")
    if ids:
        return "%s. These plugins should stop firing: %s." % (text, ", ".join(
            link(urls.get(p, ""), p) for p in ids))
    return "%s, then confirm the new version in the detection plugin output." % text


def detail(e: dict, names: dict) -> str:
    mitigations = "".join("<li>%s</li>" % esc(m) for m in e["interim_mitigations"])
    action = '<p class="note action">%s</p>' % esc(e["action"]) if e["action"] else ""
    return ('<div class="detail-body">%s%s%s<h4 class="caption">Installs</h4>%s'
            '<div class="detail-cols"><div><h4 class="caption">Interim mitigations</h4>'
            "<ul>%s</ul></div><div><h4 class=\"caption\">Verification</h4><p>%s</p></div></div>"
            "</div>" % (_notes(e), action, _facts(e),
                        "".join(_install(i, names) for i in e["installs"]),
                        mitigations or '<li class="muted">None listed.</li>', _verification(e)))


def _rows(entries: list, cells, columns: tuple, empty: str, names: dict) -> str:
    if not entries:
        return '<tr><td class="empty" colspan="%d">%s</td></tr>' % (len(columns), esc(empty))
    out = []
    for e in entries:
        tds = "".join('<td data-label="%s"%s>%s</td>' % (esc(label), cls, value)
                      for label, (cls, value) in zip(columns, cells(e, names)))
        out.append('<tr class="row" tabindex="0" aria-expanded="false">%s</tr>'
                   '<tr class="detail"><td colspan="%d">%s</td></tr>'
                   % (tds, len(columns), detail(e, names)))
    return "".join(out)


def plan_details(plan: dict) -> str:
    """Print-only section: the ranked table prints rows only, then every item's detail."""
    if not plan["items"]:
        return ""
    names = _names(plan)
    return ('<section class="block print-detail"><h2>Exposure plan detail</h2>%s</section>' % "".join(
        '<article class="print-item"><h3 class="detail-head">%d · %s · %s</h3>%s</article>'
        % (e["rank"], BUCKET_LABELS[e["bucket"]], esc(e["hostname"] or e["url"] or e["key"]),
           detail(e, names)) for e in plan["items"]))


def _plan_cells(e: dict, names: dict) -> list:
    return [(' class="rank"', '<span class="toggle" aria-hidden="true"></span>%d' % e["rank"]),
            (' class="nowrap"', _swatch(BUCKET_LABELS[e["bucket"]], BUCKET_COLORS[e["bucket"]])),
            (' class="asset"', _asset(e)), ("", _components(e, names)), ("", _owner(e)),
            (' class="action"', esc(e["action"])),
            (' class="wrap"', dash(e["fix_target"])), (' class="reason"', esc(e["reason"])),
            ("", _flags(e)), ("", esc(CREDENTIAL_LABELS[e["flags"]["credential_state"]])),
            (' class="nowrap"', _scores(e))]


def _verify_cells(e: dict, names: dict) -> list:
    return [(' class="asset"', '<span class="toggle" aria-hidden="true"></span>' + _asset(e)),
            ("", _components(e, names)), ("", _owner(e)), ("", esc(e["reason"])),
            ("", esc(e.get("next_step"))),
            ("", esc(CREDENTIAL_LABELS[e["flags"]["credential_state"]])),
            (' class="nowrap"', _scores(e))]


# --- summary sections ---

def _counts(plan: dict) -> dict:
    states = plan["coverage"]["by_credential_state"]
    return {"assets": sum(states.values()),
            "installs": sum(len(e["installs"]) for e in _entries(plan)),
            "uncredentialed": states["not-credentialed"] + states["failed"],
            "credential_scope": sum(v for k, v in states.items() if k != "not-applicable"),
            **{b: plan["coverage"]["by_bucket"][b] for b in BUCKETS}}


def _plural(n: int, one: str, many: str) -> str:
    return "%d %s" % (n, one if n == 1 else many)


def banner(plan: dict) -> str:
    n, cov = _counts(plan), plan["coverage"]
    if n["installs"]:
        lines = []
    elif sum(cov["by_verdict"].values()):
        # Installs exist but every one is patched or not affected, so no host is listed.
        lines = ["No host needs action or verification: every install found was judged "
                 "patched or not affected."]
    else:
        lines = ["No installs were found in this run."]
    bad = n["uncredentialed"]
    if bad and n["credential_scope"]:
        lines.append("%d of %d hosts %s scanned with working credentials, so %s installs can't "
                     "all be verified. Configure credentialed scans and rescan."
                     % (bad, n["credential_scope"], "wasn't" if bad == 1 else "weren't",
                        "its" if bad == 1 else "their"))
    off = sum(e["flags"]["unpatched_scan"] is False for e in _entries(plan))
    if off:
        lines.append("Scan for Unpatched Vulnerabilities was off for %s. Turn it on in the scan "
                     "policy so Tenable can report packages with no vendor fix."
                     % _plural(off, "host", "hosts"))
    if cov["rules_errors"]:
        lines.append("%s: the affected installs show as Unknown – verify."
                     % _plural(cov["rules_errors"], "rules error", "rules errors"))
    k, u = len(plan["items"]), cov["unowned_actionable"]
    lines.append("%s action." % _plural(k, "host needs", "hosts need"))
    if cov["eol_assets"]:
        lines.append("%s an end-of-life release." % _plural(cov["eol_assets"], "host runs", "hosts run"))
    lines.append("%s no named owner." % _plural(u, "host that needs action has",
                                                "hosts that need action have"))
    return "".join("<p>%s</p>" % esc(line) for line in lines)


def _exploitation(x: dict) -> str:
    def say(value, yes, no, unknown):
        return yes if value is True else no if value is False else unknown
    kev = "in CISA KEV" + (" since %s" % x["kev_date"] if x["kev_date"] else "")
    return "Exploitation: %s · %s · %s · as of %s" % (
        say(x["in_the_wild"], "exploited in the wild", "no known exploitation in the wild",
            "in-the-wild status unknown"),
        say(x["kev"], kev, "not in CISA KEV", "KEV status unknown"),
        say(x["public_poc"], "public PoC", "no public PoC", "PoC status unknown"),
        x["as_of"] or "date not stated")


def context(plan: dict) -> str:
    cves = list(dict.fromkeys(c for comp in plan["components"] for c in comp["cves"]))
    blocks = []
    for c in plan["components"]:
        fixed = "".join("<li>%s %s: <b>%s</b></li>" % (esc(c["name"]), esc(k), esc(v))
                        for k, v in c["fixed"].items()) or '<li class="muted">Not listed.</li>'
        mitigations = "".join("<li>%s</li>" % esc(m) for m in c["interim_mitigations"])
        blocks.append(
            '<div class="component"><h3 class="caption">%s · %s</h3><p>%s</p>'
            '<div class="context-cols"><div><h3 class="caption">Fixed releases</h3>'
            '<ul class="fixed">%s</ul></div><div><h3 class="caption">Interim mitigations</h3>'
            '<ul>%s</ul></div></div><p class="faq">Details and indicators: %s</p></div>'
            % (esc(c["name"]), esc(", ".join(c["cves"])), esc(_exploitation(c["exploitation"])),
               fixed, mitigations or '<li class="muted">None listed.</li>',
               link(c["faq_url"], "Tenable Research FAQ")))
    return ('<p class="eyebrow caption">Vulnerability context</p><h2>%s</h2>%s'
            % (esc(" · ".join(cves)), "".join(blocks)))


def tiles(plan: dict) -> str:
    n, verdicts = _counts(plan), plan["coverage"]["by_verdict"]
    tiles_ = [(BUCKET_LABELS[b], n[b], BUCKET_COLORS[b]) for b in BUCKETS] + [
        ("Patched (verified)", verdicts["patched"], BLUE),
        ("Likely patched", verdicts["likely-patched"], GREY),
        ("Not affected", verdicts["not-affected"], MUTED)]
    return "".join('<div class="tile clip-corner" style="--c:%s"><b>%d</b>'
                   '<span class="caption">%s</span></div>' % (c, count, esc(label))
                   for label, count, c in tiles_)


def owner_rows(plan: dict) -> str:
    groups: dict = {}
    for e in _entries(plan):
        g = groups.setdefault((e["owner"], e["owner_source"]), dict.fromkeys(BUCKETS, 0))
        g[e["bucket"]] += 1
    if not groups:
        return '<tr><td class="empty" colspan="6">No hosts need action or verification.</td></tr>'
    order = sorted(groups.items(), key=lambda kv: (
        [-kv[1][b] for b in BUCKETS[:3]], -sum(kv[1].values()), kv[0][0].lower(), kv[0][1]))
    return "".join(
        '<tr><td data-label="Owner">%s</td>%s<td data-label="Total">%d</td></tr>'
        % (_owner({"owner": o, "owner_source": s}), "".join(
            '<td data-label="%s">%d</td>' % (BUCKET_LABELS[b], c[b]) for b in BUCKETS),
           sum(c.values())) for (o, s), c in order)


def auth_section(plan: dict) -> str:
    by_key = {e["key"]: e for e in _entries(plan)}
    out = ['<p>Hosts whose credentials failed: the Auth Failure Analyzer skill works out why. '
           "Get it from its CyberAgents Exchange listing: %s</p>" % link(planner.AUTH_URL)]
    keys = [k for h in plan["handoffs"] if h["target"] == AUTH_TARGET for k in h["asset_ids"]]
    if not keys:
        out.append('<p class="muted">No hosts with failed credentials.</p>')
    else:
        hosts = [by_key.get(k, {"asset_id": k, "hostname": "", "ip": ""}) for k in keys]
        first = hosts[0]
        out.append('<div class="auth-group"><h3>Credentials failed · %s</h3>'
                   "<p>Example: <code>analyze auth failures on %s</code></p>"
                   '<ul class="hosts">%s</ul><p>Grouped by failing plugin in '
                   "<code>handoffs/auth-followup.txt</code>.</p></div>" % (
                       _plural(len(hosts), "host", "hosts"),
                       esc(first["asset_id"] or first["hostname"] or first["ip"]), "".join(
                           "<li>%s</li>" % esc(" · ".join(x for x in (
                               h["asset_id"], h["hostname"], h["ip"]) if x)) for h in hosts)))
    missing = [e for e in _entries(plan) if e["flags"]["credential_state"] == "not-credentialed"]
    if missing:
        out.append("<p>%s scanned with credentials (%s). Configure credentialed scans and "
                   "rescan.</p>" % (_plural(len(missing), "host wasn't", "hosts weren't"),
                                    esc(", ".join(e["hostname"] or e["key"] for e in missing))))
    return "".join(out)


def sources_rows(plan: dict) -> str:
    colors = {"ok": BLUE, "failed": CRITICAL, "skipped": GREY}
    return "".join(
        '<tr><td data-label="Source">%s</td><td data-label="CVE" class="nowrap">%s</td>'
        '<td data-label="URL" class="wrap">%s</td><td data-label="Fetched" class="nowrap">%s</td>'
        '<td data-label="Status">%s%s</td></tr>'
        % (esc(SOURCE_LABELS.get(s["source"], s["source"])), dash(s["cve"]),
           link(s["url"]) if s["url"] else dash(""), dash(s["fetched_at"]),
           _swatch(s["status"], colors.get(s["status"], GREY)),
           '<span class="sub">%s</span>' % esc(s["error"]) if s["error"] else "")
        for s in plan["sources"])


# --- writers ---

def csv_cell(value) -> str:
    """CSV text for one value; a leading = + - @ (or tab/CR) gets a ' so no sheet runs it."""
    if isinstance(value, (list, tuple)):
        value = " | ".join("" if v is None else str(v) for v in value)
    text = ("" if value is None else ("true" if value else "false") if isinstance(value, bool)
            else str(value))
    return "'" + text if text.startswith(FORMULA_START) else text


def csv_rows(plan: dict):
    """One row per install, carrying its asset's plan fields."""
    for e in _entries(plan):
        base = {k: e.get(k) for k in CSV_COLUMNS if k in e}
        base.update(e["flags"], **e["context"])
        base["interim_mitigations"] = e["interim_mitigations"]
        base["plugins_should_stop"] = " ".join(e["verification"]["plugins_should_stop"])
        for i in e["installs"]:
            row = dict(base, **{k: v for k, v in i.items() if k != "evidence"})
            ev = i["evidence"]
            if ev:
                row.update({"evidence_" + ("reference" if k == "reference_id" else k): v
                            for k, v in ev[0].items()})
                row["evidence_more"] = " | ".join(
                    "%s %s %s→%s" % (x["source"], x["reference_id"], x["observed"],
                                     x["expected"]) for x in ev[1:])
            yield [csv_cell(row.get(c)) for c in CSV_COLUMNS]


def write_csv(plan: dict, path) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(CSV_COLUMNS)
        w.writerows(csv_rows(plan))


def b64(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode()


def write_html(plan: dict, path, title: str) -> None:
    n, names = _counts(plan), _names(plan)
    faq = next((c["faq_url"] for c in plan["components"]
                if c["faq_url"].lower().startswith(("https://", "http://"))),
               "https://www.tenable.com/blog")
    labels = list(names.values())
    comps = (", ".join(labels[:-1]) + " or " + labels[-1]) if len(labels) > 1 else "".join(labels)
    lockup = (ASSETS / "tenable-lockup.svg").read_text(encoding="utf-8")
    generated = datetime.fromisoformat(plan["generated_at"]).astimezone(timezone.utc)
    doc = Template((ASSETS / "report.html").read_text(encoding="utf-8")).substitute(
        font=b64(ASSETS / "WorkSans-latin.woff2"),
        lockup_white=base64.b64encode(lockup.encode()).decode(),
        lockup_dark=base64.b64encode(lockup.replace("fill: #fff", "fill: #1E2426").encode()).decode(),
        iris=b64(ASSETS / "tenable-iris.png"),
        title=esc(title), components=esc(comps),
        generated=esc(generated.strftime("%Y-%m-%d %H:%M UTC")),
        cves=esc(" · ".join(dict.fromkeys(c for x in plan["components"] for c in x["cves"]))),
        asset_count=n["assets"], install_count=n["installs"],
        skill_version=esc(plan["skill"]["version"]), kit_version=esc(plan["skill"]["kit_version"]),
        blog=esc(faq), banner=banner(plan), context=context(plan), tiles=tiles(plan),
        owner_rows=owner_rows(plan),
        plan_rows=_rows(plan["items"], _plan_cells, PLAN_COLUMNS,
                        "No installs were found in this run." if not n["installs"]
                        else "No confirmed-vulnerable hosts in this run.", names),
        plan_details=plan_details(plan),
        verify_rows=_rows(plan["verify_first"], _verify_cells, VERIFY_COLUMNS,
                          "No hosts need verification.", names),
        auth_section=auth_section(plan), sources_rows=sources_rows(plan))
    Path(path).write_text(doc, encoding="utf-8")


CHROME_PATHS = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
)


def find_chrome():
    for path in CHROME_PATHS:
        if Path(path).exists():
            return path
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "msedge"):
        if shutil.which(name):
            return shutil.which(name)
    return None


def write_pdf(html_path: Path, pdf_path: Path) -> bool:
    """Print the HTML with headless Chrome. Warnings go to stderr: stdout is the summary."""
    if pdf_path.exists():  # never leave a PDF from an earlier render beside a newer plan
        pdf_path.unlink()
    chrome = find_chrome()
    if not chrome:
        print("WARN: no Chrome/Chromium found; PDF skipped. Print report.html to PDF manually.",
              file=sys.stderr)
        return False
    profile = tempfile.mkdtemp(prefix=".chrome-", dir=pdf_path.parent)
    try:
        subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        f"--user-data-dir={profile}", f"--print-to-pdf={pdf_path}",
                        html_path.resolve().as_uri()],
                       check=True, capture_output=True, timeout=120)
    except (subprocess.SubprocessError, OSError) as exc:
        # The CSV and HTML are already written, so keep going to the file list.
        print("WARN: Chrome could not print the PDF (%s); PDF skipped. Print report.html to "
              "PDF manually." % exc.__class__.__name__, file=sys.stderr)
        return False
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    return pdf_path.exists()


def render(run_dir, rules, owners_path=None, pdf=True, now=None) -> tuple:
    """Assess, plan and write every output into run_dir; returns (plan, written paths)."""
    out = Path(run_dir)
    owners = load_owners(Path(owners_path) if owners_path else None)
    run = assess.load_run(out, rules)
    results, errors = assess.assess(run, rules)
    plan = planner.build_plan(results, run, rules, owners, now or datetime.now(timezone.utc),
                              errors)
    files = [out / "exposure-plan.json", out / "report.csv", out / "report.html"]
    files[0].write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_csv(plan, files[1])
    write_html(plan, files[2], rules.REPORT_TITLE)
    auth = next((h for h in plan["handoffs"] if h["target"] == AUTH_TARGET), None)
    auth_path = out / (auth["file"] if auth else "handoffs/auth-followup.txt")
    if auth:
        auth_path.parent.mkdir(parents=True, exist_ok=True)
        auth_path.write_text(planner.auth_followup(results), encoding="utf-8")
        files.append(auth_path)
    elif auth_path.exists():  # a stale follow-up from an earlier render
        auth_path.unlink()
    pdf_path = out / "report.pdf"
    if pdf and write_pdf(files[2], pdf_path):
        files.append(pdf_path)
    elif pdf_path.exists():
        pdf_path.unlink()
    return plan, files


def warnings(plan: dict) -> list:
    cov = plan["coverage"]
    # A failed feed always warns; a skipped one only when it carries a reason (an alpine feed
    # skipped for want of an asset is not news, a skipped FAQ is).
    lines = ["WARN: %s" % (s["error"] or "%s %s" % (s["source"], s["status"]))
             for s in plan["sources"]
             if s["status"] == "failed" or (s["status"] == "skipped" and s["error"])]
    if cov["rules_errors"]:
        lines.append("WARN: rules_errors=%d: those installs show as Unknown - verify; the "
                     "rules error lines on stderr name each asset" % cov["rules_errors"])
    if cov["output_truncated_assets"]:
        lines.append("WARN: output_truncated=%d: plugin output was cut off, so these assets "
                     "may hold more installs than the plan lists"
                     % len(cov["output_truncated_assets"]))
    return lines


def main(rules, argv=None) -> int:
    parser = argparse.ArgumentParser(prog="render.py",
                                     description="Render the %s from a run folder." % rules.REPORT_TITLE)
    parser.add_argument("run_dir", help="run folder holding findings.jsonl and assets.json")
    parser.add_argument("--owners", help="owner CSV (asset_id, hostname, fqdn or ip, and owner); "
                        "defaults to owner_file in config.json beside the run folder")
    args = parser.parse_args(argv)
    try:
        plan, files = render(args.run_dir, rules, args.owners or remembered_owners(args.run_dir))
    except (ValueError, OSError) as exc:
        print("render.py: %s" % exc, file=sys.stderr)
        return 1
    run = Path(args.run_dir).resolve()
    missing = [h["file"] for h in plan["handoffs"] if not (run / h["file"]).is_file()]
    if missing:
        print("render.py: handoff file not written: %s" % ", ".join(missing), file=sys.stderr)
        return 1
    n = _counts(plan)
    print("items=%d verify_first=%d assets=%d" % (len(plan["items"]), len(plan["verify_first"]),
                                                  n["assets"]))
    for b in BUCKETS:
        print("  %s: %d" % (b, n[b]))
    for line in warnings(plan):
        print(line)
    for f in files:
        print(f)
    print("PLAN=%s" % (run / "exposure-plan.json"))
    return 0

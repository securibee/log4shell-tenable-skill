---
name: log4shell-tenable
description: Log4Shell (CVE-2021-44228, CVE-2021-45046, CVE-2021-45105, CVE-2021-44832, CVE-2021-4104) exposure plan from Tenable data via the Tenable Hexa AI MCP, written as JSON, HTML, PDF and CSV. Use when someone asks which assets are exposed to Log4Shell or wants a Log4Shell report.
---

# Log4Shell Tenable Skill

Builds one ranked exposure plan for Log4Shell (CVE-2021-44228, CVE-2021-45046, CVE-2021-45105, CVE-2021-44832, CVE-2021-4104): which hosts to fix first, which fix to apply, who owns each host, and which hosts can't be verified yet. The data comes from the **Tenable Hexa AI MCP** and nothing else: every asset, install and finding in the plan traces back to a Hexa tool call made during this run. The only other inputs are Tenable's public pages (the Research FAQ, the CVE plugin list and plugin pages).

Source of truth for the CVEs, fixed releases, mitigations and exploitation status: each component's [Tenable Research FAQ](https://www.tenable.com/blog/cve-2021-44228-cve-2021-45046-cve-2021-4104-frequently-asked-questions-about-log4shell); a component with its own `faq_url` in `log4shell/rules.py` uses that one.

**Read-only.** Use only read tools: search, list, get details and get outputs. Never launch scans, create or apply tags, build exposure initiatives, export, or change settings in Tenable. Never connect to a host.

**Credential output stays out.** Authentication plugin output holds account names and login methods. Record which authentication plugins fired, by ID only; never read, copy or print their output. From plugin 19506 keep only the `Scan for Unpatched Vulnerabilities` line.

`render.py` decides every verdict through `log4shell/rules.py`. An unknown input never counts as safe. Your job is complete, faithful input files.

## Plugins

| Plugin | Sensor | Name | Role |
|---|---|---|---|
| 156000 | nessus | Apache Log4j Installed (Linux / Unix) | detection |
| 156001 | nessus | Apache Log4j JAR Detection (Windows) | detection |
| 156002 | nessus | Apache Log4j < 2.15.0 Remote Code Execution (Windows) | vulnerable |
| 155999 | nessus | Apache Log4j < 2.15.0 Remote Code Execution (Nix) | vulnerable |
| 156057 | nessus | Apache Log4j 2.x < 2.16.0 RCE | vulnerable |
| 156183 | nessus | Apache Log4j 2.x < 2.17.0 DoS | vulnerable |
| 156327 | nessus | Apache Log4j 2.0 < 2.3.2 / 2.4 < 2.12.4 / 2.13 < 2.17.1 RCE | vulnerable |
| 156103 | nessus | Apache Log4j 1.2 JMSAppender Remote Code Execution (CVE-2021-4104) | vulnerable |

Detection plugins carry each install's version and path; `log4shell/rules.py` parses their output. CVE plugins come from step 2 and are evidence. Context plugins add facts the rules need.

## Reports folder

Runs are saved in a reports folder that the user picks (`<reports>` below): any directory that holds a `.log4shell-tenable-reports` marker file. Each run gets its own folder in it, `<reports>/<YYYY-MM-DD-HHMM>/` (`<run>` below). Settings that last between runs go in `<reports>/config.json`. Run every `python3` command from this skill's directory (the folder that holds this file, `<skill>` below), so `exposure_kit` imports.

Before step 1, check the current directory:

```bash
[ -f .log4shell-tenable-reports ] && echo "REPORTS $(pwd -P)" || echo "NO_REPORTS $(pwd -P)"
```

- `REPORTS <path>`: that path is `<reports>`. Go to step 1.
- `NO_REPORTS <path>`: send this to the user as a normal message, word for word (fill in `<path>` only), then end your turn and wait for their reply. Do not use AskUserQuestion for it: its prompt would replace the explanation.

  > **Pick a reports folder first.** Each run saves asset names, IP addresses and exposure findings from your Tenable tenant, so runs go in a folder of their own rather than whatever directory you happen to be in (right now: `<path>`). Why:
  > - **Asset data stays out of git.** A reports folder can't sit inside a git repo, so findings can't be committed anywhere by accident.
  > - **Everything is in one place.** Every run, and the owner settings the skill remembers between runs, lives in this folder.
  > - **Sessions stay separate.** Claude Code keeps conversation history and memory per directory, so exposure runs don't mix with your other work.
  >
  > The folder is just a directory with a small `.log4shell-tenable-reports` marker file. Nothing is moved or deleted. If you pick a directory other than this one, start a new Claude Code session there afterwards (`cd <folder> && claude`) and ask again.
  >
  > **Where should the reports folder go?** Reply with:
  > 1. `~/log4shell-tenable-reports` (default)
  > 2. This directory, `<path>`; the run continues right away
  > 3. Another path of your choice, such as an existing reports folder from an earlier version of this skill

  Their reply is the answer. Expand `~` to an absolute path, then check it:

  ```bash
  reports_check() {   # takes the absolute path of the proposed reports folder
    P="${1%/}"; [ -n "$P" ] || P=/
    case "$P" in /*) ;; *) echo "NOT_ABSOLUTE"; return;; esac
    [ -e "$P" ] && [ ! -d "$P" ] && { echo "NOT_A_DIR"; return; }
    A="$P"; while [ ! -d "$A" ]; do A=$(dirname "$A"); done   # nearest existing ancestor
    A=$(cd "$A" && pwd -P)
    [ -d "$P" ] && P=$(cd "$P" && pwd -P)
    H=$(cd "$HOME" && pwd -P); S=$(cd "<skill>" 2>/dev/null && pwd -P)
    { [ "$P" = / ] || [ "$P" = "$H" ]; } && { echo "TOO_BROAD"; return; }
    [ -n "$S" ] && case "$A/" in "$S"/*) echo "IN_SKILL"; return;; esac
    git -C "$A" rev-parse --is-inside-work-tree >/dev/null 2>&1 && { echo "IN_GIT_REPO"; return; }
    echo "OK $P"
  }
  reports_check "<path>"
  ```

  | Status | Action |
  |--------|--------|
  | `OK <path>` | Create the marker (below). If `<path>` is the current directory, it is `<reports>`: go to step 1. Otherwise stop, and tell the user to start a new session there (`cd <path> && claude`) and ask again. Do not run from the old directory. |
  | `IN_GIT_REPO` | Refuse: findings could be committed by accident. Ask for another path. |
  | `IN_SKILL` | Refuse: the skill's folder must stay a clean copy. Ask for another path. |
  | `TOO_BROAD` | Refuse `/` and the home directory itself. Suggest `~/log4shell-tenable-reports`. |
  | `NOT_A_DIR` / `NOT_ABSOLUTE` | Say what is wrong and ask for another path. |

  Create the marker. This never overwrites an existing marker and never moves or deletes anything, so an existing reports folder keeps its runs and `config.json`:

  ```bash
  mkdir -p "<path>" && cd "<path>" && { [ -f .log4shell-tenable-reports ] || printf '# Reports folder for the log4shell-tenable skill.\ncreated: %s\n' "$(date +%F)" > .log4shell-tenable-reports; }
  ```

## Steps

1. **Preflight.** Look for the Hexa tools in your tool list, e.g. `mcp__tenable__workbenches_get_vulnerability_outputs` (the prefix follows whatever name the server was added under). If they are absent, stop and give the user this setup, then end the run:
   ```
   claude mcp add --transport http tenable https://cloud.tenable.com/mcp \
     --header "X-ApiKeys: accessKey=<ACCESS_KEY>;secretKey=<SECRET_KEY>"
   ```
   Requirements: Tenable One Foundation or Advanced, **Enable Hexa AI MCP** turned on in Hexa AI settings, API keys from Settings > My Account > API Keys, and Standard User or higher. Restart Claude Code after adding the server.
   *Done when the Hexa tools are callable, or the user has the setup block.*

2. **Coverage.** Create `<run>` with `cd <skill> && python3 -m exposure_kit.collect start <run>`, which stamps the start time; the kit ingests only Hexa calls made after it. Exploitation, public exploit code, fixed releases and Tenable's plugin coverage change fast, so re-check every one of them now; the values in `log4shell/rules.py` are defaults only. Read each tool's schema before calling it.
   - **FAQ:** WebFetch the FAQ for each component in `COMPONENTS` in `log4shell/rules.py`: its own `faq_url` when that entry has one, otherwise `FAQ_URL`. For each component, take the CVEs the FAQ ties to Log4Shell (not related or older CVEs it mentions in passing), the fixed release per release line, the interim mitigations, and the exploitation status: whether exploitation in the wild is known, whether the CVE is in CISA KEV and since when, and whether a public exploit or proof of concept exists, with the date the FAQ gives for it. Write `<run>/faq.json`:
     `{"url", "read_at", "components": {"<component id>": {"cves": [...], "fixed": {"<line>": "<version>"}, "mitigations": [...], "faq_url", "read_at", "exploitation": {"in_the_wild", "kev", "kev_date", "public_poc", "as_of"}}}}`
     `faq_url` and `read_at` are optional per component: write them when that component's FAQ differs from the top-level one. Use `true`, `false` or `null` for the exploitation flags; `null` means the FAQ doesn't say. Leave out any field the FAQ doesn't give, so the default stays. If the fixed releases differ from `COMPONENTS`, say so in the summary. If one fetch fails, leave that component out and say so; the report then uses its defaults and names the FAQ that was not read.
   - **Plugin search:** for each CVE, call `plugins_search_plugins(cve=<CVE>)` with `sort=newest`, and page until the last page (with `sort=newest`, paging returns each plugin once). Then run **ingest** (below), which keeps one hit per plugin ID and sensor, maps the sensor to `VM`, `WAS` or `Cloud`, and writes `<run>/plugins.json`.
   - **Public plugin list:** WebFetch `https://www.tenable.com/cve/<CVE>/plugins` for each CVE. Note released plugins the search did not return and the "Coming Soon" (pipeline) entries.
   *Done when every CVE has been paged to the end, `plugins.json` is written, both public pages have been fetched (or the failure noted), and `faq.json` exists or its failure is noted for the summary.*

   **Ingest.** The kit reads every Hexa call and its full result from this session's transcript, so **never copy, paste, retype or summarize a tool result into a command.** Run
   ```
   cd <skill> && python3 -m exposure_kit.collect ingest <run> --rules log4shell.rules
   ```
   after each batch of calls. It routes each new call by tool name and arguments, prints one `<tool> <args> -> <summary>` line per call and last `ingested=<n> seen=<n> unrouted=<n> errors=<n> transcripts=<n>`. Calls already merged are skipped, so run it as often as you like. Make every Hexa call yourself in this session, not in a subagent: ingest reads only the session that ran `collect start`. Act on the per-call lines: `more=yes` or `more_outputs=yes` means page on; `error` means retry that call (back off on HTTP 429) and ingest again; `unrouted` is a call made with arguments the kit doesn't recognise, so redo it exactly as this file says. If it prints `no session transcript`, pass `--transcript <path to this session's .jsonl>`.

3. **Pull data.** Read each tool's schema before calling it. Back off and retry on HTTP 429. Make the calls below with exactly the arguments shown, so ingest can route them, and run ingest after each batch. **`<run>` holds only files the kit writes.** A result ingest cannot route or parse is a kit gap: report it in the summary and go on. Never write a script, a scratch file or a hand-parsed table into the run folder, and never edit a kit-written file by hand.
   - **Workbench outputs.** For each detection and context plugin in `COMPONENTS`, call `workbenches_get_vulnerability_outputs(plugin_id)`. Ingest takes the role from `log4shell/rules.py` and the source from `plugins.json`, keeps the raw output (including a trailing `... (truncated)`), dedupes, and reports `added=<n> more_outputs=yes|no limited=yes|no`. When either is `yes`, or the call returned 10 hosts, repeat it with `age` set to 1, 7, 14, 30, 90, 180 and 365; a smaller age covers fewer hosts, so the windows surface what the full call cut off.
   - **Detection enumeration.** For each detection plugin, page `tenable_one_search_findings` with `filters` = `[{"property":"finding_detection_id","operator":"contains","value":["<plugin id>"]},{"property":"state","operator":"!=","value":["FIXED"]}]`. Ingest keeps only findings whose name matches that plugin's name in `plugins.json`, records their asset IDs in `enumerated.json`, and reports `kind=enum added=<n> fixed=<n> assets=<n> more=yes|no name_filter=applied|missing`. Page with `offset` while `more=yes`. `name_filter=missing` means `plugins.json` has no entry for that plugin: say so in the summary.
   - **Asset info.** Call `workbenches_get_asset_info(asset_id)` once for every enumerated asset. Ingest keeps the hostname, IPv4s, FQDN, OS, the `Scan Information` last seen and any agent line. For cloud and container assets, take the name from `tenable_one_search_assets` and leave IP and OS blank.
   - **CVE findings.** For each CVE from step 2, call `tenable_one_search_findings` with `filters` = `[{"property":"finding_cves","operator":"=","value":["<CVE>"]}]`. **One CVE per call: a finding does not print its CVE list**, and the kit takes it from the call's filter, never from the plugin ID. Repeat with a `product` filter added (`TENABLE:WAS` makes the rows `WAS`, `TENABLE:CLOUD` makes them `Cloud`), paging with `offset` while `more=yes`. The kit skips `FIXED` and records the state, name and asset ID the finding carries.
   - **Package findings** (container and cloud assets, which detection plugins can't see). For each term in `package_terms` in `COMPONENTS`, call `tenable_one_search_findings` with `filters` = `[{"property":"finding_name","operator":"contains","value":["<term>"]},{"property":"sensor_type","operator":"=","value":["CONSEC","CLOUD_SCAN"]},{"property":"state","operator":"!=","value":["FIXED"]}]` and page it fully; ingest records them as `Cloud` package rows. A term that returns more than 1,000 findings is reported as incomplete.
   - **Scores and attack paths.** Call `tenable_one_search_assets` in batches with the filter `asset_id` `=` a list of up to 100 IDs. Then run it with the filter `apa_asset_critical_paths_count` `>` `0`, and again with `apa_asset_high_paths_count` `>` `0`, each paged.
   - **Credentials and HTTP.** Make one `tenable_one_search_findings` call per ID in `exposure_kit.hexa.AUTH_PLUGIN_IDS` with `finding_detection_id` `contains` that ID and `{"property":"finding_severity","operator":"=","value":["INFO"]}`, paged. Do the same for plugin 10107. Ingest records them as signals: **these keep asset IDs only.** Never call `workbenches_get_vulnerability_outputs` for an authentication plugin, and never read, copy or print its output.
   - **Nessus Agent.** When `tenable_one_list_inventory_properties` names a source or sensor property, call `tenable_one_search_assets` filtered on the agent value (a value containing `agent`, which is how ingest recognises it) and page it. Leave it out when there is no such value, and say so.
   - **Unpatched scan.** Call `workbenches_get_vulnerability_outputs(19506)` with `age` 1, 7, 14, 30, 90, 180 and 365 in order; ingest is what reduces it. It keeps only the `Scan for Unpatched Vulnerabilities : yes|no` line, because the rest can hold the scan account name; never read, copy, quote or print any other line of it yourself.
   *Done when the last ingest shows `errors=0` (or each error is noted for the summary), every detection plugin has an enumeration count, every enumerated asset has asset info, and every CVE search and package term is paged to the end or reported incomplete. Zero counts as a result; a plugin you never queried does not.*

4. **Build the run files.** Run ingest once more, then `cd <skill> && python3 -m exposure_kit.collect assets <run>`. It adds an empty-output detection row for an enumerated asset that no output window reached, so that asset shows as Unknown – verify instead of disappearing, then writes `<run>/assets.json` from everything collected plus the 19506 rows in `findings.jsonl`: identity from asset info, sources and agent as `sensors`, scores, the attack-path level, the authentication plugin IDs, `http_service`, `unpatched_scan`, and `owner_tag` for step 5. It prints `assets=<n> detection_rows=<n> auth=<n> unpatched=<n> critical=<n> high=<n>`. Do not edit `assets.json`; re-run the matching `collect` command instead.
   *Done when `collect assets` exited 0, `assets.json` exists, and every asset key in `findings.jsonl` is a key in `assets.json`.*

5. **Owner.** Resolved in this order, and render applies it:
   - **Owner file (optional).** A CSV the user exports from a CMDB or spreadsheet. Ask once whether they have one, and remember the path in `<reports>/config.json`, whose keys are `{"owner_file": <path or null>, "owner_tag_category": <name or null>}`. It needs an `owner` column and at least one of `asset_id`, `hostname`, `fqdn` or `ip`. Headers are case-insensitive, the file is UTF-8 (a BOM is fine), matching ignores case, the first non-blank owner wins, and blank owners are ignored. It wins over tags. When `--owners` is left out in step 7, `render.py` uses the remembered `owner_file`, and stops with an error naming the file if it has gone or `config.json` can't be read, so owners are never dropped silently. Then ask the user for the file again.
   - **Tenable tag.** List categories with `tagging_list_tag_categories_and_values` or `tenable_one_search_tags`. If one looks ownership-like (Owner, Team, Business Unit, App Owner), ask the user to confirm it, or to choose between several, and remember it as `owner_tag_category`. Then, per tag value, find its assets with `tenable_one_search_assets` using the `tag` parameter and set that asset's `owner_tag` in `assets.json` to `{"category": "<category>", "value": "<value>"}`.
   - Otherwise the host shows as unassigned. The plan never guesses an owner.
   Reuse the remembered settings on later runs; ask only when none exist or the file has gone.
   *Done when the owner file is settled (or skipped) and `owner_tag` is set wherever a confirmed tag applies.*

6. **Vendor advisories (only when `<skill>/fetch_advisories.py` exists).** Run `cd <skill> && python3 fetch_advisories.py <run>`. It makes public GET requests to vendor advisory feeds, writes `<run>/advisories/`, and prints one `source=… cve=… status=…` line per feed. Report every `status=failed` line: the affected installs are judged without that feed, and never marked Patched. Skip this step when the file is absent.
   *Done when the advisories are fetched and every failed feed is noted for the summary, or the skill has no fetch script.*

7. **Render.** Run `cd <skill> && python3 render.py <run>`, adding `--owners <owner file>` when the user gave a new one. It works offline and writes `exposure-plan.json`, `report.csv`, `report.html`, `report.pdf` and, when any host's credentials failed, `handoffs/auth-followup.txt`. The PDF needs Chrome or Chromium; without one it prints a `WARN` line on stderr and skips the PDF. It prints `items=<n> verify_first=<n> assets=<n>`, the count per bucket, any `WARN` lines, the paths written, and last, `PLAN=<absolute path to exposure-plan.json>`.
   *Done when the last line printed is `PLAN=…`, the files exist (or a WARN says why the PDF was skipped), and `items=` plus `verify_first=` cover every host with an active vulnerable or unverifiable install from step 3.*

8. **Summarize** in the chat, in this order:
   - Counts by verdict and by bucket: Fix FIRST, Fix NEXT, Fix SOON, Verify first (from the render output and `coverage` in `exposure-plan.json`) When Fix FIRST is empty because no host is internet-facing, say that plainly rather than leaving the bucket unexplained.
   - The top Fix FIRST items, each with its owner and action.
   - Actionable hosts with no named owner (`flags.unowned`), with the count.
   - Coverage gaps: what Tenable data alone could not settle, from Known limits below; detection plugins with output for fewer assets than they enumerated; hosts flagged `output_truncated`; package terms reported as incomplete; CVE plugins listed as "Coming Soon"; and any change between the FAQ and the defaults in `log4shell/rules.py`.
   - Credential follow-ups: one plain sentence on how many hosts lacked working credentials; hosts whose credentials failed, with one example `analyze auth failures on <asset id>` and the [Auth Failure Analyzer](https://exchange.tenable.com/skills/auth-failure-analyzer/) listing, which carries the install steps (this skill never runs it; the full list is in `handoffs/auth-followup.txt`); hosts with no credentials get "configure credentialed scans and rescan"; and, when `unpatched_scan` is `false` anywhere, "Turn on Scan for Unpatched Vulnerabilities in the scan policy so Tenable can report packages with no vendor fix."
   - Exploitation status per component (in the wild, CISA KEV, public exploit or proof of concept) with its as-of date and the time the FAQ was read.
   - Interim mitigations per component. They reduce exposure but do not fix it, so the patch is still required.
   - The paths of the files written, the `PLAN=` path, and a link to the FAQ.
   - End with: "No changes were made in Tenable."
   *Done when every item above is in the reply, in this order.*

## Known limits

State these when they apply; each is something the user can configure or check.

- Whether a CVE finding on a host with dozens of jars should mark every install, or only the one the plugin named.
- Whether `log4j` as a package term is too broad: it also matches `log4j-api` and vendored copies that are not the runtime.
- Whether a mitigation is configured: not available from Tenable data.
- Cloud and container package findings: only partly available from Tenable data (package findings by name).
- Hosts scanned without working credentials can't be verified; rescan with credentials.
- Each workbench call returns at most 10 outputs, and each output is cut at about 500 characters, so a host with many installs may show only the first ones; the report flags these hosts.
- Turn on Scan for Unpatched Vulnerabilities in the scan policy so Tenable can report packages with no vendor fix.
- Findings Tenable marks `FIXED` are left out.

Kit version 1.3.0.

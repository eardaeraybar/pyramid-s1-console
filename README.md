# Pyramid

*A local alert console for SentinelOne*

Pyramid lists SentinelOne threats and unified alerts in one console, reads their full details live, and
assigns, annotates, mitigates and closes them in SentinelOne. It adds SLAs, reports, chat
notifications and an audit log. It is a single program with no installer, for Windows, macOS and Linux.

![Alerts with demo data](docs/alerts.png)

## Try it

Download the program for your system from **Releases**, or build it with Go 1.27.5 or later:

```
go build -o pyramid .
./pyramid -demo
```

`-demo` needs no token, makes no connections and writes nothing to disk. Its hosts, users and alerts are
invented. Open http://127.0.0.1:8765.

![Dashboard with demo data](docs/dashboard.png)

## Your data

**Pyramid can change records in SentinelOne**: closing, assigning, notes, mitigation (kill, quarantine) and
file fetching. Set `"actions_enabled": false` and use a read-only token to only watch.

Pyramid connects to the SentinelOne console in your config and to the chat webhooks you configure. There is
no telemetry and no AI service. Webhook messages contain alert titles, severities, hosts, IP addresses and users.

The API token is kept in the operating system's credential store. The audit log, owners and the history of
closed records (30 days) are plain files next to the config; they are not encrypted.

The page listens on `127.0.0.1` only. Other users of the same computer can open it unless `ui_password` is
set. The password travels over plain HTTP, so put TLS in front before you expose the console to a network.

The programs are not signed. Compare a download with `SHA256SUMS` in the release. On Windows choose More
info → Run anyway; for macOS see below.

## Windows setup

1. Put `pyramid.exe` and `config.json` in the same folder (for example `C:\SOC\`).
   Copy `config.example.json` to `config.json` and edit the URLs.
2. Store the API token in Windows Credential Manager (input is hidden and never written to the config):
   ```
   pyramid.exe -set-token sentinelone
   ```
3. Test the connections:
   ```
   pyramid.exe -check
   ```
4. Run it: double-click `pyramid.exe`. The browser opens `http://127.0.0.1:8765`.

**Keep it running.** Pyramid only polls, notifies and auto-closes while it runs, so on the SOC
machine install it as a scheduled task instead of leaving a window open:
```
pyramid.exe -install-task logon     (starts when you log on)
pyramid.exe -install-task boot      (starts with Windows, nobody logged on; run as administrator)
pyramid.exe -remove-task            (stops and removes it)
```
Run it as the Windows user who stored the token: tokens in Credential Manager belong to that user.
`boot` asks for that user's Windows password, which Task Scheduler stores; run the command again
after changing the password. The task has no window, does not open the browser, writes its messages to
`pyramid.log` next to the config, and is started again within five minutes if it stops. Turn off
sleep on that machine. To upgrade, run `-remove-task`, replace the file and install the task again.

## macOS setup

`pyramid-mac` is for Apple silicon (M1 and later), `pyramid-mac-intel` for Intel Macs. Tokens go to the
macOS **Keychain** instead of Credential Manager; everything else is the same.

1. Put `pyramid-mac` and `config.json` in one folder, for example `~/pyramid/`, and keep
   the config private: `chmod 600 config.json`. (The console also looks in
   `~/Library/Application Support/pyramid/config.json`, or use `-config <path>`.)
2. In Terminal, in that folder:
   ```
   chmod +x pyramid-mac
   ./pyramid-mac -set-token sentinelone     # stored in the login Keychain as "pyramid"
   ./pyramid-mac -check
   ./pyramid-mac -open                      # -open opens the browser; Ctrl+C stops it
   ```
3. If macOS says the program "cannot be opened" or is from an unidentified developer (this happens
   when the file was downloaded, AirDropped or copied from a mail), clear the download flag once:
   `xattr -d com.apple.quarantine pyramid-mac`. A copy you built yourself with `./build.sh`
   does not need this.

The token can be seen or deleted in Keychain Access (search for "pyramid"), or deleted with
`./pyramid-mac -delete-token sentinelone`.

## Linux setup

As on macOS, with `pyramid-linux` or `pyramid-linux-arm64`. Tokens go to the Secret Service (GNOME Keyring,
KWallet). On a server without one, replace `token_store` with `"token_env": "PYRAMID_S1_TOKEN"` and set that
variable. The per-user config is `~/.config/pyramid/config.json`.

The config is read from `-config` or `$PYRAMID_CONFIG`, then the folder of the program, then `pyramid/` in the
user config folder. The working directory is not searched.

Without a `config.json`, or with no source enabled in it, the console does not start and says why.
Synthetic demo data is shown **only** when started with `-demo` (for trying the console and for the
tests); it is never mixed with real sources and nothing from it is written to disk.

## Console pages

| Page | Purpose |
|---|---|
| Dashboard | Open records by source and severity, SLA breaches, age of open records, arrivals and closes per hour, top entities and detections, analyst workload, median time to close |
| Reports | Closed records, SLA met, MTTA and MTTR for 7, 14 or 30 days, by severity, source and analyst, with closes per day. Summary and per-record CSV, and a print layout for "Save as PDF" |
| Alerts | All open records with saved views, filters (severity, source, status, category, SentinelOne site and mitigation, time), column chooser, paging, CSV export and a side detail panel (overview, all fields, notes, events, related records, raw JSON) |
| Entities | Hosts, IP addresses and users with open records; take or close all records of one entity |
| Sources | Connection health, endpoint, record count, poll duration, per-source "Poll now", the status of each chat notification channel |
| Audit log | Every assign, status, close, note and mitigation action taken from the console, with the analyst name |
| Settings | Analyst name, notifications (desktop / sound, minimum severity), density, text size, time format, colour-blind palette, polling interval, shortcuts, service info |

## Required API permissions

| Source | Token | Read | Close |
|---|---|---|---|
| SentinelOne | Service User API token | Threats View, Agents View, Sites View (site names of STAR alerts), Users View (assignee list), Alerts View (unified alerts) | Threats: analyst verdict, incident status, notes. Assign: a role that may assign alerts (Viewer cannot) |

For monitoring only, set `"actions_enabled": false` on the source and give the token read-only permissions.

## What does taking a record do?

**Assign… → Me** (or `A`; *Take all* on the Entities page) marks records as yours: the Owner column, the *Mine* and *Unassigned* views
and the dashboard show who is working on what. Owners are kept in `claims.json` next to the audit log,
and a record's owner is dropped once it is no longer open. In the source system:

- **SentinelOne:** sets the incident status to *In progress* and adds a note (STAR alerts: status only).

If the source part fails, the record is still taken in the console and the result shows a warning.

## SentinelOne unified alerts and assigning

Besides threats (and legacy STAR alerts), the console reads SentinelOne's unified **Alerts** page
(GraphQL API): Anomaly Detection, CWS and STAR alerts that the older endpoints no longer return.
A unified alert that is the same detection as a listed threat is not shown twice; the threat gets
its assignee instead. Turn this off with `"unified_alerts": false`.

**Assign…** (bulk bar or detail panel) sets the SentinelOne assignee, picked from SentinelOne's own
user list, or *Unassigned*. The assignee shows in the Owner column. It works for unified alerts and
for threats that also appear there. The action is looked up in SentinelOne for each request, so a
token whose role may not assign alerts (such as Viewer) gets a clear error and nothing changes.
Unified alerts are closed like threats: verdict, note and *Resolved* go to SentinelOne in one call.

**Notes.** The Notes tab of a SentinelOne record has a box to add a note; it is saved in
SentinelOne as `[Pyramid] <your name>: <text>` (a Viewer role may add notes to unified alerts).
Taking a unified alert adds a note with your name; on a threat whose status the role may not
change, it adds that note through unified alerts instead.

**Events and detail.** The Events tab of a SentinelOne record lists its storyline's events (process,
command line, target process, file, network, registry), newest first, up to 500. They come from the
Singularity Data Lake with a PowerQuery (`/sdl/v2/api/queries`, the replacement of Deep Visibility,
which SentinelOne removes on 2027-02-15); a Viewer role may run it. The window is the record's first
to last seen time, one hour either side, at most a week. For a pre-execution (static) detection,
whose storyline has no events, the storylines that touched the file (by SHA1, on the same host) are
shown instead. On the All fields tab, a unified alert also shows its MITRE ATT&CK techniques,
observables, the process tree (actor and parents, with SHA1 and publisher) and the full OCSF record.
"Open in SentinelOne" opens the alert itself.

**Permissions.** Every hour the console asks SentinelOne which role the token has and which
actions it may run. The Sources page lists them (✓ / ✕, the reason on hover), and Close / Assign
buttons are hidden where the source would refuse them.

**Fetch threat file** (SentinelOne threats, detail panel → *Fetch file…*). The agent uploads the
threat's file to the SentinelOne cloud as a password-protected zip; the dialog then checks every
15 s and offers *Download zip*. Pyramid passes the zip through without opening it. The zip password
(10+ characters, upper, lower, digit, special) is proposed by the dialog, kept only in that browser
for the threat, and never written to the audit log or the note. Requests (`fetch-file`) and
downloads (`fetch-file-download`) are audited with host, file path and SHA1. Needs the role's
*Endpoint Threats → Fetch Threat File* permission, shown on the Sources page.

**Fetch files in bulk**: select threats in the grid → *Fetch files…* (up to 100). One password
is used for the batch (kept in the browser per threat); the dialog shows each threat's state
(not fetched / requested / ready), sends requests only for the missing ones, and *Download as one
zip* streams a zip that holds each ready threat's own password-protected zip
(`host_threatid_file.zip`, stored, not recompressed) plus `MANIFEST.txt` (what is in it, what is
missing and why; no passwords). Each request and each download is audited per threat with the
batch size. A file counts as fetched only when the threat has the agent's "uploaded a threat file"
activity; SentinelOne's own cloud sample (`/threats/{id}/download-from-cloud`) is not used: it
exists without any request and is zipped with a password Pyramid does not know. A file fetched
outside this browser shows its password as *unknown*; tick *Also re-fetch* to request it again
with the batch password.

## Grid helpers

- **Group repeats** (toolbar, on by default): records with the same source, title, host and status
  are one row with a ×N badge; the badge expands the group, the row checkbox selects all of it.
- **Needs action** view: records not mitigated on the endpoint, or critical/high with no owner
  (overdue records have their own *SLA breached* view).

## SLA

Each severity can have two deadlines, in minutes from first seen: `take` (someone takes the record)
and `close`. The SLA column, the *SLA breached* view and the dashboard show what is due or overdue.
Without an `"sla"` key the defaults are critical 15 min / 4 h, high 1 h / 24 h, medium 8 h / 72 h;
`"sla": {}` turns SLAs off. A record with a SentinelOne assignee counts as taken.

## Chat notifications (Teams, Slack)

The service posts new records (at or above `min_severity`) and SLA breaches to webhooks, so the team
is told even when nobody has the console open. The webhook URL is a secret: store it like a token.

```
pyramid.exe -set-token teams-webhook      (paste the webhook URL)
pyramid.exe -test-notify                  (sends a test message to every webhook)
```

- **Teams:** create the webhook with the *Workflows* app ("Post to a channel when a webhook request is
  received"); `"format": "teams"` sends an Adaptive Card.
- **Slack:** an Incoming Webhook URL with `"format": "slack"`.
- **Other tools:** `"format": "generic"` posts plain JSON (`event`, `title`, `records`).

Records already open when the service starts, and breaches that already existed, are not announced,
so a restart does not flood the channel. A record that arrives already overdue gets one message.
`console_url` (e.g. `http://soc-pc:8765/`) adds an "Open Pyramid" link. Delivery status and a
"Send test" button are on the Sources page.

## Closed records and time to close

When a record leaves the open list, closed from this console or in SentinelOne
itself, the console writes it to `resolved.jsonl` next to the audit log (kept 30 days). The dashboard
uses it for "Closed in 24 h", closes per hour, median time to close and SLA met. Limits:

- Closes in the source are seen by comparing two complete polls, so their time is accurate to one
  polling interval.
- Closes from a time the service was not running (or the machine slept) are read from SentinelOne
  after the first poll, when the gap was longer than 10 minutes. `covered.json` holds the time up to
  which the history is complete. The close time is SentinelOne's last update of the record, and the
  time taken in Pyramid is unknown for them. Each run is a `backfill` line in the audit log.
- Records of `test_sites` are not written to the history.
- "Closed" means "no longer in the open list": a record that drops out because of a filter change
  (e.g. `min_threat`, `incident_statuses`) is counted too.
- A poll that hit the record limit is not used, so missing records are never counted as closed.

## Reports

The Reports page (and `GET /api/report.csv?days=7`, `&records=1` for one row per record) is built
from `resolved.jsonl`, so it covers at most the last 30 days.

- **MTTA** (time to acknowledge): first seen → taken in the console. A close from the console
  without a take counts as the acknowledgement; source closes that were never taken are left out.
- **MTTR** (time to resolve): first seen → closed, here or in the source. Median and 90th percentile.
- **SLA met**: share of closes within the severity's `close` deadline (severities without one are left out).
- Analysts are the person who closed the record in the console, or its owner when it was closed in the source.

**Print / Save as PDF** prints the report on white A4 paper whatever is on screen, with a
header that names the period, when it was generated and by whom; demo data is marked as such.
The period is whole calendar days (today and the days before it), the same days as the chart.

CSV cells that start with `=`, `+`, `-` or `@` are prefixed with `'` so a spreadsheet does not run them as formulas.

## Record limits

Each source returns at most `limit` open records (default 500). When a source has more, the console
says so in the header, on the Sources page and with `-check`. Raise `limit` for that source if this happens.
For SentinelOne STAR alerts the status filter is sent to the API; if the console rejects it, the
alerts are filtered locally and the warning says open ones may be missing.

## What does close do?

- **SentinelOne:** sets the analyst verdict, adds the note, then sets the incident status to `resolved`.
  No mitigation (kill/quarantine) is performed.

**Bulk and critical closes need extra confirmation.** When a close covers `close_guard.bulk_threshold`
records or more (default 10), or any critical record, the analyst must type the number of records (and,
when `close_guard.min_note` is above 0, write a justification of at least that many characters; default 0 =
the note is optional). The server enforces this,
so a request that skips the dialog is refused too, and the audit log marks these closes as `guarded`.

Every action is appended as a JSON line to `audit.log` next to the config
(time, client, source, id, reason/verdict, note, result) and is listed on the Audit log page.
The file is rotated at 10 MB: `audit.log` becomes `audit.log.1`, older files shift up to `audit.log.5`
and the oldest is deleted, so at most about 60 MB is kept. Copy the rotated files elsewhere (or to your
SIEM) if you need a longer history.

## Settings (config.json)

| Field | Default | Description |
|---|---|---|
| `refresh_interval` | 30 | Source polling interval in seconds. Can also be changed in the UI |
| `listen` / `port` | 127.0.0.1 / 8765 | Exposing the UI to the network requires `ui_user` + `ui_password` |
| `audit_log` | `audit.log` next to the config | |
| `sources.*.verify_tls` / `ca_file` | true / — | No extra setting is needed if your internal CA is in the Windows certificate store |
| `sources.*.ui_url` | `url` | Console URL for "Open in …" links when it differs from the API URL |
| `sources.*.link_template` | built in | Custom "Open in …" link: `{ui}` = ui_url, `{id}` = record id, e.g. `{ui}/detections/{id}` |
| `sentinelone.star_link_template` | alerts list | Per-alert link for STAR alerts, if your console version has one. By default STAR alerts open the alerts list |
| `test_sites` | [] | Site names (e.g. a breach-and-attack simulation site) whose records are listed with a *test* badge but get no SLA, send no notification, stay out of reports, the dashboard and every view but *All open* and *Test sites* |
| `sources.sentinelone.auto_close` | – | `{ "sites": [...], "verdict": "true_positive_benign", "batch": 4500 }`: every poll, the open records of these sites are given a true-positive verdict, noted (`[Pyramid] auto-closed …`) and resolved in SentinelOne **by filter** (site + open + created more than 2 minutes ago), oldest first, so records are not listed one by one. `batch` (default and maximum 4500: SentinelOne refuses a threat action on more than 5000) caps threats and unified alerts per pass. Unified alerts go first, verdict, note and resolve in one call: SentinelOne then resolves their threat too and shows the note there, so each record gets the note once; threats are only closed (with the note) once no unified alert is left open, i.e. threats that have none. Records are not assigned (`assign_to` is ignored). Meant for test traffic (breach-and-attack simulation): everything open in these sites is closed. One audit line per pass; a pass that closes nothing and fails pauses it for 10 minutes; a busy SentinelOne scheduler is retried next pass |
| `close_guard.bulk_threshold` / `critical` / `min_note` | 10 / true / 0 | Extra confirmation for bulk or critical closes; `bulk_threshold: 0` and `critical: false` turn it off |
| `sentinelone.include_star_alerts` | false | Also list STAR / Custom Rule alerts |

Token options: `token_store` (recommended), `token_env` (environment variable name), `token` (plain text, not recommended).

## Keyboard shortcuts

`/` search · `j` / `k` next / previous record · `x` select record · `a` assign to me · `c` close · `o` open in the source console · `r` poll now · `Esc` close panel or dialog

## Tests

```
go test ./...           # server, sources, SLA, reports, close guard
node webtest/run.mjs    # browser tests: Node 22+ and Chrome, no npm packages
```

`webtest/run.mjs` builds the console, starts it in demo mode on a spare port, drives a headless
Chrome through the DevTools protocol and checks pages, appearance, filters, keyboard shortcuts, take,
the close guard, reports and the printed report. Set `CHROME=` if Chrome is not in the
default place, `HEADFUL=1` to watch. Failure screenshots go to `webtest/out/`.

## Build

`./build.sh` runs vet and the tests, then writes the programs for Windows, macOS and Linux (x64 and arm64)
to `dist/`. Pushing a tag such as `v1.0.0` that matches `version` in `main.go` publishes them as a release.

## Security

See [SECURITY.md](SECURITY.md). Never post a token or real alert data in an issue.

## Licence

[Apache License 2.0](LICENSE). Third-party components are listed in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

Pyramid is an independent project. It is not affiliated with or endorsed by SentinelOne, Inc. SentinelOne is a
trademark of SentinelOne, Inc.

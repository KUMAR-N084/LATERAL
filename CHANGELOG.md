# Changelog

## 15 Dec 2026: two test faults fixed, grade-only replay

- `tests/test_ops_collector.py`: the outbox test's sample events are now dated "now"; their fixed date (7 Dec) had
  become more than 7 days old, which LATERAL rightly refuses.
- `operational/scripts/replay_test.py`: the per-source rate limit, switched off while the replay is stored, is switched
  back on afterwards (it stayed off for later tests in the same session). New `--grade-only`: grades a finished replay
  again without storing or checking anything; a full run now records its sample (users, days, options) in the replay
  database. Run time corrected to several hours (the 13 Dec run took 307 minutes with 3 workers).
- One new test (363 in all): build environment 355 passed, 8 skipped; real MongoDB on the laptop 8 passed.
- `results/live_replay_report.md` and `live_replay_metrics.json`: the replay of 13 Dec, graded again on 15 Dec.
- Documents brought up to date with the live behaviour model (README, ARCHITECTURE, RESEARCH_LIMITATIONS, TEST_REPORT,
  DEVELOPMENT_PROGRESS).

## 13 Dec 2026: behaviour model and attack paths in the live part

- New `operational/lateral_ops/behaviour.py` and rule AI-BEHAVIOUR: an Isolation Forest scores each person's hour on 27
  features, trained on LANL days 0 to 7 without labels; alerts name the features furthest from normal.
- New `operational/lateral_ops/paths.py`: attack paths per incident and joined across incidents (the research rule).
- Console: model card, model view in each model alert, Attack path tab, Live attack paths page, local-learning setting
  (off by default). API: `/incidents/{id}/path`, `/paths`, `/paths/{id}`, `/model`, `/model/scores`.
- New `operational/scripts/replay_test.py` and `run_replay_test.bat`: the live part tested on LANL. 20 new tests.

## 11 Dec 2026: test count confirmed

- Full suite on the laptop after the 10 Dec night changes: **332 passed, 10 skipped, 0 failed** (342 tests). Build
  environment: 334 passed, 8 skipped. The six tests added that night are all console tests (26 to 32).
- `TEST_REPORT.md`: the table of what the tests cover is counted again from the test files (it had fallen behind).

## 10 Dec 2026 (late night): a close button, a dashboard tour, spacing fixes

Asked for on 10 Dec at 21:45: a close button on Getting started, an explanation of each part of the live dashboard on
first use (like a game's first-run tips), and no more overlapping or crowded cards.

- **Getting started** has **Close** (to the dashboard) and **Take the dashboard tour** at the top right.
- **Dashboard tour** (`app/tour.js`): on a person's first visit to the dashboard, 13 steps, one part outlined at a time
  with the rest dimmed; Next, Back, Skip tour, Esc and the arrow keys; parts not on screen are skipped (8 steps on a
  phone, where the sidebar is folded); on a small screen the card sits at the bottom instead of over the part. Shown once
  per account (new preference `toured`, checked by the API); can be taken again from Getting started. The tour's words
  are put on the page as text, never as HTML. The release script now packs `app/tour.js` and scans `.js` files for
  credentials.
- **Spacing**, from a page-by-page check at 1366 px: chain step titles no longer break mid-word; room between the
  chart's notes and the live stream, under the incident chain and around "Open this incident"; the "rule-based" tag no
  longer breaks across lines; the last note in Settings no longer runs over its box's border; the Alert centre status
  filter reads "Unacknowledged" (the longer label was cut off); the decision box on incidents is taller so its example
  shows whole; Getting started's step cards are full width unless a demonstration is running; the "Live" breadcrumb is
  blue like every other link; on a phone the page starts below the sidebar button instead of under it.
- **Tests.** 4 new in `tests/test_ops_console_dec10.py` (the `toured` preference; the tour script is safe to put in the
  page and covers every part; Close goes to the dashboard and the tour starts once and not on the next redraw; the tour
  can be taken again, once); one updated (default preferences). Build environment: 334 passed, 8 skipped. Originals of
  the changed files in `_ui_backup_10dec_tour\`.

## 10 Dec 2026 (night): sign-in first, Getting started once, a grouped menu

Asked for on 10 Dec at 21:18: the console showed its whole menu on the sign-in page, and Getting started sat second in
the menu for everyone, every time.

- **Sign-in first.** While the live service runs, someone who is not signed in sees only a sign-in card in the middle of
  the page, whatever address they opened: no sidebar, no menu, no research pages. After signing in they land on that
  address. Signing out returns to the card and the dashboard address. No sign-up, on purpose: accounts come from an
  administrator, because anyone with an account can read the alerts. With the service down nobody can sign in, so the
  research pages stay open as before; the Academic edition has no accounts and is unchanged.
- **Getting started once.** A person's first sign-in opens Getting started; the page marks itself seen in a new
  preference, `onboarded` (true or false, checked by the API, kept with the account). Afterwards it is under Help.
- **Menu.** Grouped as the redesign brief asks: Operations, Detection, Administration, Help; Research stays folded at
  the bottom. Users and People and devices still show only to the roles that may open them.
- **Tests.** 2 new in `tests/test_ops_console_dec10.py` (the `onboarded` preference is checked and per person; signed
  out shows only the card, the first sign-in opens Getting started once and the second does not); two existing tests
  updated (default preferences, sign-in wording). Build environment: 330 passed, 8 skipped. The originals of the changed
  files are in `_ui_backup_10dec_signin\`.

## 10 Dec 2026 (evening): graphite redesign, plain dashboard wording, monitoring status

The first part of the redesign brief of 10 Dec (the parts that change the most with the least risk three days before
submission). Built and checked in the build environment, then copied to the laptop.

- **Look.** The 9 Dec "drafting table" layer is replaced: a flat graphite background (#101318) with no blueprint grid,
  glow or gradient; IBM Plex Sans everywhere (the serif titles are gone and the serif font is no longer loaded), IBM Plex
  Mono only for identifiers, times and measured values; thin borders, 6 px corners and no shadows or lifting cards;
  blue (#5B91D8) for buttons, links, tabs, focus and the open page in the sidebar; amber kept for the LATERAL mark only;
  severity colours (critical red, high orange, medium amber, low blue, informational grey) used for severity alone, always
  with a shape mark beside them. The pulsing dot on the dashboard no longer moves.
- **Dashboard wording.** "Threat level: Under attack / Watch / Calm" is now "Open alerts: Needs attention / Review / No
  open alerts", because an alert is a lead and not a confirmed attack. With the worker stopped or no source connected, an
  empty list shows as "Monitoring incomplete" in grey instead of a green all clear. The line under the title said the page
  refreshes every 5 seconds; it now says new alerts and incidents show within about a second and the counts refresh every
  5 s. The band also shows when its figures were read.
- **Monitoring status.** A line under the signed-in person in the sidebar, redrawn every second (figures read at most every
  5 s): Monitoring operational, degraded, Detection stopped, No sources connected, No sources set up or unknown, each with a
  word and a mark, not colour alone, and the time it was checked. It is worked out from the worker and the sources only,
  never from the alerts.
- **Tests.** `tests/test_ops_console_dec10.py` (3 tests: the monitoring states, words and marks for every state, and an
  empty alert list with the worker stopped not shown as all clear); one existing test updated for the new wording.
  Build environment: 328 passed, 8 skipped; laptop (from `D:\Downloads\Final_project\LATERAL`): 326 passed, 10 skipped.
- **Not done from the brief** (see `DEVELOPMENT_PROGRESS.md`): the three-pane incident workspace, the employee portal
  redesign, Ctrl+K, and a full check of the brief's 30 smaller flaws. The originals of the changed files are in
  `_ui_backup_before_10dec_redesign\`.

## 9 Dec 2026 (afternoon): eighteen console improvements

Asked for on 9 Dec at 11:06; built and checked in the build environment, copied to the laptop, suite passed there on
10 Dec (323 passed, 10 skipped).

- **Search** in the sidebar (press `/`) for accounts, computers, incidents, alerts and sources: `GET /api/v1/search`.
  The text is matched literally and case-insensitively, and each part is searched only if the role may read it.
- **Time range** in the sidebar (15 min to 30 days, or all), applied to the alert centre, incidents and the event
  explorer; alerts and incidents take `since_minutes` (latest activity). The default is kept with the account.
- **Live updates** switch (or `p`): pauses all redrawing; a bar on the list pages says the view is paused. It lasts one
  sign-in on purpose, so a console is never left frozen for the next day.
- Filters and the selected row survive page changes and live redraws; the selection follows the alert, incident or
  event by its id, not its row number.
- **Columns**: show or hide columns and sort by any of them; times and severities sort by their real order.
- **Saved views**: named sets of filters, kept with the account (up to 20, checked by the API).
- A click on a block of the dashboard chart opens the events it counted: same kind, same received-time window, fixed at
  the moment the chart was counted (`computed_at` in `/metrics`; `types`, `received_from` and `received_to` on
  `/events`).
- Identifiers and timestamps ready to copy, and each alert's, incident's and event's evidence as JSON with secret-looking
  fields blanked and long values cut.
- Keyboard shortcuts (`g` then a letter for each page, `/`, `p`, `[`, Esc), listed in Settings.
- Breadcrumbs above every page title; the incident page shows which incident is open.
- Display settings: list above details or side by side (40, 50 or 60%), 8, 15 or 30 rows in panels, comfortable or
  compact tables. Side by side goes back to one above the other below 1,200 pixels.
- **Getting started** page: set-up checklist and the ten demonstration steps, ticked when LATERAL sees each happen.
- One style of empty, error and disconnected message on every page; a service that answers with a server error is shown
  as failing, not as "not running".
- Text contrast checked (at least 4.5 : 1 everywhere); no animation when the system asks for reduced motion.
- Fixed while testing: the first click after a sidebar search was lost; the Columns menu showed nothing ticked after a
  filter change (a Streamlit 1.67 fault, worked around); chart clicks looked up the wrong time field; the demonstration
  steps missed alerts still open from a rehearsal and step 4 could tick early; an empty chart axis read "0.000000";
  buttons were cut off in the side-by-side layout. `components.html` and `use_container_width` (being withdrawn) replaced.
- Not built: drag-to-resize panels (Streamlit cannot; the layout and row settings stand in) and a light theme (optional,
  left out).
- Tests: 6 new in `tests/test_ops_console_dec9.py`; the default-preferences test updated for the new settings.
- Both editions rebuilt on 10 Dec in `releases\` (the 9 Dec builds kept in `releases\_previous_9dec`), with new
  checksums in `RELEASE_SHA256.txt`; credential scan clean; from a fresh unzip, Operational 325 passed and 8 skipped,
  Academic 82 passed. `lateral_v1_new` brought in line.

## 9 Dec 2026: from the laptop demo

- The console has a finishing layer (dark theme only): blueprint grid background, serif page titles (IBM Plex Serif,
  added to `static/fonts`), an amber rule under titles and the brand, lit panels, steadier numbers, tabs, buttons and a
  sign-in card. The dashboard board and the incident chain stack on narrow screens. Styles only; no page logic changed.
- The intranet says the account is locked on the wrong password that locks it (before, only from the next try).
- The worker opens `worker.log` only when it runs, so test runs no longer write into the real log.
- `measure_performance.py` takes its delays from its own run only.
- Both editions rebuilt on 9 Dec in `releases\` with `RELEASE_SHA256.txt`; a new alert reaches the open Alert centre in
  about a second (measured 0.9 s on the laptop).
- The worker checks sign-ins, intranet activity and program starts before Sysmon connections and DNS lookups, so a burst
  of bulk telemetry no longer delays their alerts.
- New alerts show at once: the console asks LATERAL every second whether anything changed (`GET /api/v1/changes`) and
  redraws the open list page; the worker looks for new events every 0.2 s.
- pypdf 6.17.0 to 6.21.4 (25 published vulnerabilities in the old version); account names in pop-ups can no longer carry
  markdown; one unescaped note fixed.
- CPU readings of the worker and the API were always 0% (a new psutil handle on every reading); fixed, with a test.
- A sender (collector or intranet) told "slow down" (429) or unable to reach LATERAL now pauses as a whole, doubling the
  pause up to 5 minutes; before, only the refused batch waited and the next one went out a second later. LATERAL's 429
  now says how long to wait (Retry-After: 60), which the senders honour. Found with the collector and Sysmon on 9 Dec.
- `LIVE_DEMO_GUIDE.md` records the laptop run; `TEST_REPORT.md` has the laptop results. Tests: 321 (313 pass here, 8 need
  a real MongoDB).

## v1.0 (8 Dec 2026): Academic Edition v1.0 and Operational Edition v1.0 beta

The 42-point corrections list of 7 Dec 2026, worked through in priority order. `DEVELOPMENT_PROGRESS.md` has each
point with its cause, change, tests and what is still open; this is the summary.

### Priority 0: defects (7 Dec, night)

| # | Was | Now |
|---|---|---|
| 1 | Packages made outside the project, with no check for keys | `scripts/make_release.py` builds both editions from a fixed list and stops on anything that looks like a key; `rotate_keys.bat` |
| 2 | Any "OK" counted a whole batch as delivered | one result per event; refused events kept with the reason, never counted as delivered |
| 3 | Waiting events kept in memory, lost on a crash | a SQLite outbox on disk in each sender until LATERAL confirms each event |
| 4 | A damaged checkpoint stopped the collector; a cleared log was never read again | every gap is recorded and shown |
| 5 | One login without an exact time put every attack-path link in whole hours | each link timed on its own; step 8 outputs byte-identical |
| 6 | Rule settings checked only to be 0 to 100,000 | per-rule limits, checked together; a refused change saves nothing |
| 7 | The clean-up deleted events incidents point to | evidence of open incidents kept, other evidence archived |
| 8 | New activity could change a decided incident | it opens a related incident; reopening is an audited administrator step |

8 Dec, from testing on the laptop: wrong intranet passwords lock only that account (not every account on the device),
the intranet locks after 5 wrong passwords, and the alert sound plays for every alert.

### Priority 1: detection and correlation (8 Dec)

- **9** One person's intranet and Windows activity join one incident, only through links an administrator verified;
  each join shows its basis, confidence and evidence. New People and devices page.
- **10** Live AI detection set aside (no real training data the author agrees to use); live detection stays
  rule-based and the limit is documented.
- **11** Four DNS rules (burst, many domains, new domains, a program's first lookup), each against the computer's past.
- **12** Five connection rules (burst, many addresses with a local-network sweep, new destinations, a program's first
  connection, first remote-administration connection to a local computer). No byte or packet claims.
- **13** Process rules use each computer's habits (familiar tools drop to informational, tools started by document or
  browser programs go up), a new rule for a familiar program started by an unfamiliar parent, and exclusion lists
  whose use is counted. Stored rules get new settings on upgrade without losing an administrator's changes.
- **14** Severity from evidence: independent kinds of evidence, consequences, importance and verified links, with the
  reasons stored on the incident. Several rules on the same events no longer make an incident critical. An analyst's
  severity is no longer overwritten by the next alert.
- **15** Events that arrive late make the worker check the later events they affect; no duplicate alerts; the
  incident history records each correction.
- **16** Alert budget: urgent warnings always shown, routine ones limited per hour and grouped beyond that, every
  outcome counted, workload figures, priority order. A grouped alert keeps every reason.
- **17** An interactive relationship graph per incident (direct and inferred edges, success and failure apart,
  confidence and reasons), in the console, the API and the PDF.

### Priority 2: security and reliability (8 Dec)

- **18** Intranet sessions can be ended one by one (sign out everywhere else; administrators sign a person out); an
  ended session's cookie no longer works.
- **19** Every API route checked against every role in a test.
- **20** Sources limited to their own event types; Windows sources tied to their computer; refused keys counted and
  audited without flooding.
- **21** Request bodies over 2 MB refused before they are read; a per-address request limit; query-operator injection
  tested; API documentation pages can be switched off.
- **22** No twin incidents or alerts when two workers race (unique current keys); real-MongoDB tests written.
- **23** The collector can be told not to collect processes, connections, DNS lookups or command lines.
- **25** CPU and memory of the API and the worker (psutil), processing and warning delays, refused counts, quiet sources.

### Priority 3: console and modes (8 Dec)

- **26 to 29** LIVE or STALE on the dashboard with the reason; rule-based detection labelled; warnings counter;
  notifications open their incident; the health page shows delays, resources, the warning budget and workload;
  administrators set the budget and important accounts; sources show the pinned computer.
- **30** The intranet's My account lists signed-in browsers; its People page signs a person out.
- **31** Historical replay of recorded LANL sign-ins through the live pipeline (`operational/scripts/replay_lanl.py`),
  kept apart as "LANL replay", and a rule for one account signing in to several new computers. The research page
  "Live replay" is now "Score replay".

### Priority 4: testing, documents, releases (8 Dec)

- The full suite on Python 3.11, 3.12 and 3.13 (`TEST_REPORT.md`); pypdf added so the PDF checks run.
- Real-MongoDB tests (`tests/integration`, `operational/run_integration_tests.bat`), a performance measuring script
  (`operational/scripts/measure_performance.py`) and an end-to-end checklist (`LIVE_DEMO_GUIDE.md`), all run on the
  laptop on 8 and 9 Dec (`TEST_REPORT.md`).
- New documents: `ARCHITECTURE.md`, `INSTALLATION.md`, `USER_GUIDE.md`, `SECURITY.md`, `API_DOCUMENTATION.md`,
  `LIVE_DEMO_GUIDE.md`, `TEST_REPORT.md`, `RESEARCH_LIMITATIONS.md`, this file; `README.md`, `operational/LAN_GUIDE.md`
  and `DEVELOPMENT_PROGRESS.md` updated. `CHANGES_FROM_1.0.0.md` is folded into this file.

### Upgrading a laptop that runs the 7 Dec build

Stop LATERAL, replace the code files (keep `.venv`, `operational\.env`, logs and the checkpoint files), then:

    .venv\Scripts\python -m pip install -r requirements-lock.txt      (adds psutil and pypdf)

In `operational\.env`, set `LATERAL_PORTAL_LOGIN_MAX_FAILS=5` if it still says 10, and add any of the new settings from
`.env.example` you want to change (all have defaults). Start LATERAL: the database set-up, the new rules and the new
rule settings are added on start, and existing incidents and alerts get their new keys.

### Compared with release 1.0.0

The Operational Edition holds 227 files against 1.0.0's 133: 120 unchanged, 13 changed, 94 new, 0 removed (compared by SHA-256 of each file).

Changed: `.gitignore`, `README.md`, `app/core.py`, `pyproject.toml`, `requirements-lock.txt`, `requirements.txt`, `results/live_budget.csv`, `results/live_budget_report.md`, `scripts/check_live_budget.py`, `src/ifbaseline/reconstruct/graph.py`, `streamlit_app.py`, `tests/test_regressions_dec6.py`, `tests/test_step8.py`.

New, by folder: (top level) 12, app 2, operational 54, scripts 1, tests 25.

Unchanged: the research pipeline except `src/ifbaseline/reconstruct/graph.py` (requirement 5), every research result except the score-replay budget check (`results/live_budget.*`, redone on 7 Dec with the validation replay by `scripts/check_live_budget.py`), and every research test except the two that gained cases.

### Not done, or not yet on the laptop

- Live AI detection (10) and its validation (37): set aside, documented.
- Email notifications: not built (agreed).
- On the laptop (Windows 11, Python 3.14.5): the real-MongoDB tests passed (8 of 8, 8 Dec); the full suite passed
  (309 passed, 10 skipped on 8 Dec; 312 passed, 10 skipped on 9 Dec after that morning's changes); the end-to-end
  checklist, the performance measurement and the collector with Sysmon were run on 9 Dec. Still to do: the Windows half
  of checklist step 10, and `rotate_keys.bat` if the folder was ever shared.
- The report, the IEEE paper and the abstract are not part of the code; the report and paper wait for the author's
  go-ahead.

## 1.0.0 (7 Dec 2026): final academic release

The research project on the public LANL Cyber1 dataset: Isolation Forest and the new-host rule, incidents, attack-path
reconstruction, per-user profiles, the label-free check, the console's research pages. Frozen; kept unchanged in
`D:\Downloads\MCA_project_code`.

## Only on the laptop, never in a package

Made by `setup.bat` and while LATERAL runs, never shared or put on GitHub: `.venv`, `operational\.env` (settings and
keys), `operational\logs`, `operational\run`, `operational\outbox`, `operational\backups` (password hashes). The
database itself is in MongoDB, not in the folder.

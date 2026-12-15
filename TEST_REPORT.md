# Test report (8 Dec 2026, laptop results added 9 and 10 Dec)

What was tested, where, and what is still to be tested. Every result below was produced by running the tests; nothing
is estimated.

## Where

| | |
|---|---|
| Build environment | Linux (Anthropic's cloud workspace), not the laptop |
| Python | 3.11.18, 3.12.3 and 3.13.18, each in its own environment with the packages of `requirements.txt` |
| Database | mongomock 4.x (an in-memory MongoDB stand-in; it does not enforce validators and has no real indexes) |
| Browser checks | Chromium (Playwright) against the real API, worker, intranet and console running in the build environment |
| Laptop (8 Dec, 23:25 to 23:32) | Windows, Python 3.14.5, the MongoDB Community Server service, the Operational package of 8 Dec night (SHA-256 checked) |
| Not available there | Windows, Python 3.14, a real MongoDB server (its download servers are blocked), Sysmon |

## Results

| Python | Passed | Failed | Skipped | Time |
|---|---|---|---|---|
| 3.13.18 | 311 | 0 | 8 | 8 min 22 s |
| 3.12.3 | 311 | 0 | 8 | 8 min 39 s |
| 3.11.18 | 311 | 0 | 8 | 8 min 36 s |

The 8 skipped tests are the real-MongoDB tests (`tests/integration`), which skip unless `LATERAL_TEST_MONGO_URI` is set.
The three runs ran at the same time on one machine, so their times are longer than one run alone. 3.11 and 3.12 each
printed one warning from the test client library (Starlette deprecating its use of httpx); it is not from LATERAL's code.

Command: `python -m pytest -q -rs tests/`

## On the laptop (Windows 11, Python 3.14.5, MongoDB service)

| Date | What | Result |
|---|---|---|
| 8 Dec | Full suite (`.venv\Scripts\python -m pytest -q -rs`) | 309 passed, 10 skipped, 0 failed. The 10: the 8 real-MongoDB tests (run separately) and the 2 in `tests/test_ops_control.py` (lines 85 and 148) that send Linux process signals and skip on Windows; starting and stopping on Windows is checked with `start.bat` and `stop.bat`. |
| 8 Dec | Real MongoDB (`operational\run_integration_tests.bat`) | 8 passed in 8.3 s (`operational\logs\integration_results.txt`). The two-workers test passed once: that run showed no twin incident or alert; it does not show that the two threads met at the same instant every time. |
| 9 Dec | End-to-end checklist, steps 1 to 8, 12, 13 | Done; what was seen is in the last column of `LIVE_DEMO_GUIDE.md` |
| 9 Dec | `stop.bat` and `start.bat` | Ran twice; everything stopped cleanly and came back with the data intact |
| 9 Dec, 07:32 | Performance, first run (`operational\logs\performance-20261209-073230.md`), 5,000 test events in batches of 500 | API stored 1,312 events/s; the worker checked 187 events/s; event to alert median 0.9 s (95% within 1.1 s, 10 alerts); event to warning median 1.6 s (95% within 2.3 s); the same batch sent again was stored 0 times (500 duplicates, 0.41 s); 5 console users at once: 50 requests, 0 errors, median 67 ms; MongoDB queries 1 to 5 ms. "Event to checked" (median 10.7 s) is mostly queueing: the 5,000 arrived in under 4 s, faster than the worker checks them. **CPU figures from this run are wrong** (0%): a bug in how CPU was read, fixed the same day; to be measured again. Memory: API 74 MB, worker 40 MB. |
| 9 Dec, 07:45 | Performance, second run after the CPU fix (`operational\logs\performance-20261209-074522.md`), same load | API stored 1,373 events/s; the worker checked 172 events/s; highest CPU seen: worker 42%, API 6%; memory: worker 40 MB, API 74 MB; duplicates 0 stored again (500 reported, 0.53 s); 5 console users: 0 errors, median 68 ms; MongoDB queries under 3 ms. Event to alert and to warning were "not measured" here: the test accounts still had the first run's alerts open, so this run only extended them, and the script counts only alerts made in its own run. The first run's figures (0.9 s and 1.6 s) stand. |
| 9 Dec, 07:50 | Collector with Sysmon (first try) | Sysmon works: program starts, DNS lookups, sign-ins arrived (5,942 Windows events in the hour). But with 9,901 events waiting (3,404 left in the old spool since 7-8 Dec), LATERAL's limit of 6,000 a minute answered 429 and the collector kept sending a new batch every 1 to 2 seconds. Nothing was lost (all waiting in the outbox). Fixed the same morning: the sender pauses as a whole and honours Retry-After. |
| 9 Dec, 07:54 | Full suite on the laptop after the morning's changes (before the sender fix) | 312 passed, 10 skipped, 0 failed (the 8 real-MongoDB tests and the 2 Linux-only ones); the test run no longer writes into `operational\logs\worker.log` |
| 9 Dec, 08:17 | Collector with Sysmon, second try (after the sender fix) | Step 9 passed: AUTH-SUCCESS-AFTER-FAIL (high) for the Windows account; NET-BURST, process and DNS alerts. The collector now waits about a minute after each 429. Sysmon sent about 18,000 events in 10 minutes; the worker's queue reached 6,338, which led to the priority fix (sign-ins before bulk telemetry). |
| 9 Dec, 08:25 | New alert on screen | 0.9 s from the 5th wrong intranet password to the new alert on the open Alert centre page, without touching it |
| 9 Dec, 08:42 | End-to-end step 10 | Passed: a person linked to a Windows and an intranet account; alerts from both sources joined one incident (INC-0024) through verified links |
| 9 Dec, 08:57 | Both editions rebuilt (`releases\`) and tested from a fresh unzip | Credential scan clean; Operational 319 passed, 8 skipped; Academic 82 passed |
| 10 Dec, 10:41 | Full suite on the laptop after the console improvements of 9 Dec afternoon | 323 passed, 10 skipped, 0 failed in 4 min 21 s (the same 10 as before). First run with the system Python failed to load the tests (`No module named 'argon2'`): the command must use `.venv\Scripts\python.exe`, as written above. |
| 10 Dec, 21:11 | Full suite on the laptop from the new folder `D:\Downloads\Final_project\LATERAL`, after the evening's interface changes | 326 passed, 10 skipped, 0 failed in 3 min 58 s (the same 10 as before). A first run at 21:04 was stopped with Ctrl+C after 64 tests; nothing failed in it. |
| 11 Dec, 19:50 | Full suite on the laptop from `D:\Downloads\Final_project\LATERAL`, after the close button, dashboard tour and spacing changes of 10 Dec night | 332 passed, 10 skipped, 0 failed in 5 min 32 s (the same 10 as before: 8 real-MongoDB, 2 Linux-only). One warning from FastAPI's test client about a deprecated `httpx` use; not from this project's code. |
| 11 Dec, 20:00 | Full suite in the build environment (Python 3.13), from the copy pushed to GitHub | 334 passed, 8 skipped, 0 failed in 3 min 3 s |
| 13 Dec, 16:42 | Fair test of the live part on LANL (`run_replay_test.bat`) on the laptop | Finished in 307 minutes with 3 workers, 772,842 events. Results in `results/live_replay_report.md` (see `RESEARCH_LIMITATIONS.md`). |
| 14 Dec | Full suite in the build environment after the behaviour model and attack paths (362 tests) | 352 passed, 8 skipped, 2 failed: the collector outbox test (its sample event, dated 7 Dec, was now more than 7 days old and rightly refused) and the per-source rate-limit test (only after the replay test, which left the limit off). Both were faults in the tests; fixed on 15 Dec. |
| 15 Dec, 08:10 | Full suite in the build environment (Python 3.13) after the two fixes and the grade-only mode (363 tests) | 355 passed, 8 skipped (real MongoDB), 0 failed in 4 min 35 s |
| 15 Dec, 08:25 | Real-MongoDB tests on the laptop (`run_integration_tests.bat`, Python 3.14.5) | 8 passed, 0 failed |
| 15 Dec, 08:25 | `run_replay_test.bat --grade-only` on the 13 Dec replay | Every graded figure the same as the full run |
| 10 Dec, 10:45 | Both editions rebuilt and tested from a fresh unzip (build environment, Python 3.13) | Credential scan clean; Operational 325 passed, 8 skipped; Academic 82 passed |
| 9 Dec, 07:48 | Restore of the backup taken before the runs (`restore.bat`) | Worked: a safety copy was written first, then the database went back to 9,681 events with no test events and no test source; the accounts and INC-0010 (confirmed, critical) were intact after `start.bat`. |

## Changes on 9 Dec and the suite after them

The console's finishing layer (styles only), the dashboard board and incident chain stacking on narrow screens, the
intranet saying "locked" on the wrong password that locks the account, the worker opening its log file only when it runs,
and the performance script measuring delays from its own run only. Full suite in the build environment (Python 3.13):
**318 passed, 8 skipped, 0 failed** after the review fixes of 8 am, with eight new tests: the lock message, the worker
log, the performance delays, CPU readings, the sender's pause, Retry-After, the change check and markdown in pop-ups.
The first six were checked to fail with their fix removed. pip-audit: no known vulnerabilities
in `requirements-lock.txt` or `requirements-research-lock.txt` (pypdf raised from 6.17.0 to 6.21.4).

## Changes on 9 Dec afternoon (console improvements)

The eighteen console improvements (see `CHANGELOG.md`). Six new API tests in `tests/test_ops_console_dec9.py`: search
(literal matching, odd characters never cause a server error, length limits, results limited by role), the time range on
alerts and incidents, events by several types and by received-time window (a window that ends before it starts and a
wrong date are refused), display preferences (checked values, kept per person, pausing never stored) and saved views
(duplicate names, wrong page, long or non-text filters, more than 20 refused). One existing test was updated because the
default preferences gained five display settings. Build environment (Python 3.13): **325 passed, 8 skipped**; laptop
10 Dec: **323 passed, 10 skipped**.

## Changes on 10 Dec late night (close button, dashboard tour, spacing)

4 new tests in `tests/test_ops_console_dec10.py`: the `toured` preference starts false, refuses a number and is saved;
the tour script has exactly one closing script tag, covers every dashboard part and puts its words in as text; Close
on Getting started opens the dashboard, the tour frame is drawn on that first visit, the preference is set, and the next
redraw has no tour; asking for the tour again draws it once. Build environment: **334 passed, 8 skipped**. Browser check
on the test system: the whole first-visit flow at 1440 px (13 steps, Done removes everything, a reload does not start it
again) and at 390 px (8 steps, card at the bottom, Esc closes it); every live page captured at 1366 px before and after
the spacing fixes. Laptop run: still to do.

## Changes on 10 Dec night (sign-in first, Getting started once)

2 new tests in `tests/test_ops_console_dec10.py`: the `onboarded` preference starts false, refuses "yes", is saved and is
kept per person; with the live service running and nobody signed in the console shows only the sign-in card (no menu,
no research pages), a first sign-in opens Getting started and marks it seen, and the next sign-in opens the dashboard.
Updated: the default preferences now include `onboarded`, and the sign-in wording. Build environment (Python 3.13):
**330 passed, 8 skipped**. Browser check on the test system: the card at 1440 px and 390 px; first sign-in on
Getting started; sign-out back to the card; second sign-in on the dashboard; signing in from a Live incidents link
opens Live incidents. Laptop run: still to do.

## Changes on 10 Dec evening (redesign, first part)

`tests/test_ops_console_dec10.py`, 3 new tests: every monitoring state from the worker and sources (unknown, detection
stopped, none set up, a disabled source not counted, none connected, degraded with the silent source named, operational);
every state and every alert level has a word and a mark, and the old words "Under attack" and "Calm" are gone; the live
dashboard with no alerts and the worker stopped says "Monitoring incomplete" and never "No open alerts". One existing
console test now expects "Needs attention". Build environment (Python 3.13): **328 passed, 8 skipped**. Browser check on
the test system: dashboard, alert centre, incidents, sources, sign-in, research overview and evaluation at 1440 px, and
the dashboard at 1024 px and 390 px. Laptop (from `Final_project`, 21:11): **326 passed, 10 skipped**.

## What the tests cover (363 on 15 Dec)

| Group | Files | Tests |
|---|---|---|
| Research (LANL pipeline, reconstruction, console research pages, uploads) | `test_step2.py` to `test_step9.py`, `test_attack_map.py`, `test_incident_card.py`, `test_ceiling.py`, `test_live_queue.py`, `test_readers.py`, `test_regressions_dec6.py`, `test_uploads.py` | 82 |
| Live: event intake and delivery | `test_ops_api.py` 11, `test_ops_sender.py` 9, `test_ops_collector.py` 5, `test_ops_collector_checkpoint.py` 17, `test_ops_control.py` 8 | 50 |
| Live: detection | `test_ops_detection.py` 19, `test_ops_rules_config.py` 25, `test_ops_dns.py` 8, `test_ops_network.py` 10, `test_ops_process.py` 8, `test_ops_late_events.py` 6, `test_ops_replay.py` 6, `test_ops_behaviour.py` 9, `test_ops_replay_test.py` 3 | 94 |
| Live: incidents and investigation | `test_ops_identity.py` 10, `test_ops_incident_lifecycle.py` 5, `test_ops_severity_budget.py` 8, `test_ops_graph.py` 7, `test_ops_retention.py` 6 | 36 |
| Live: security | `test_ops_security_p2.py` 19, `test_ops_portal.py` 15 | 34 |
| Live: console | `test_ops_console.py` 8, `test_ops_console_p3.py` 9, `test_ops_console_dec9.py` 6, `test_ops_console_dec10.py` 9, `test_ops_console_dec13.py` 5 | 37 |
| Live: tools | `test_ops_tools.py` (the measuring script runs; its numbers are not reported) 1, `test_ops_paths.py` (attack paths) 4 | 5 |
| Packages | `test_release.py` (both editions: file lists, credential scan, no laptop files) | 17 |
| Real MongoDB | `tests/integration/test_real_mongo.py` | 8 (skipped here) |

Counted with `pytest --collect-only` on 15 Dec.

The live tests run the real code in one process: the intranet (Flask test client), the API (FastAPI test client), the
detection worker, and the console (Streamlit's AppTest). The research tests use small synthetic data.

## Mutation checks

To check that the tests can fail, parts of the new code were broken on purpose, one at a time, and the tests run again
(the code was restored after each):

| Area | Broken on purpose | Caught |
|---|---|---|
| Connection rules (12) | every address treated as local; admin-port rule without the local check; program start not added | 3 of 3 |
| Process rules (13) | no familiarity; no document-program check; exclusions by name only; no settings added on upgrade; history ignoring the parent | 5 of 5 |
| Severity and budget (14, 16) | raised whenever 2 alerts; shared events not grouped; budget applied to urgent warnings; analyst's severity ignored; no "matters more" condition | 5 of 5 (the shared-events one by a network test added for it) |
| Late events (15) | no re-check; every re-check result kept; no "nothing new" rule; re-check of events received later | 2 of 4. The other two are guards the queue order and the "nothing new" rule already make redundant; the code behaves the same without them, so no test can tell. |
| Graph (17) | failed and successful sign-ins merged; no inferred links; device links shown as direct | 3 of 3 |
| Priority 2 | event types per source; host check; body limit; ended intranet sessions; incident current key | 5 of 5 |

## Checked in a real browser (build environment)

On 8 Dec, with the real API, worker, intranet and console running and Chromium driving the intranet (3 wrong
passwords then a correct one for `asha`, refused documents, 9 downloads; 5 wrong passwords for `vikram`):
- the incident's Relationships tab drew the graph with no browser console errors. The first drawing put the failed
  and successful sign-ins on top of each other and ran a line through another box; both were fixed and checked again;
- Why this severity listed the factors (critical: authentication and data access, a success after failures,
  downloads, restricted documents asked for or opened);
- the incidents page subtitle was out of date and was corrected.

On 9 Dec afternoon, the console improvements were checked in Chromium against the real API, worker and console with
a sandbox sending intranet events every 12 seconds: search and its result buttons, `g a` and the other shortcuts, pause
and resume, a click on a chart block (82 events of that block opened), Columns (hide a column, sort by severity), a saved
view applied after the filter was cleared, side by side at 1,440 pixels and stacked at 1,024, the Getting started steps
ticking from real failed sign-ins, and the disconnected message with the API stopped.

## Not tested yet

| What | Why not | How |
|---|---|---|
| The 9 Dec afternoon console additions looked at by hand on the laptop | checked in Chromium in the build environment; the laptop ran only the test suite | restart, then try `/`, `p`, a chart click, Columns and a saved view |
| End-to-end step 14 (LANL replay) and step 11 as rewritten | optional; step 11's original wording could not be done | `LIVE_DEMO_GUIDE.md` |
| The full LANL replay (about 22,000 events for 24 hours) | too slow on the in-memory stand-in | `replay_lanl.py` on the laptop |

When those are run, add their results here with the date, the laptop and the Python version.

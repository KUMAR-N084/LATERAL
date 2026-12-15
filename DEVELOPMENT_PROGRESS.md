# LATERAL v1: development progress

Requirements: "LATERAL v1 — Final Corrections and Application Enhancements" (42 items, received 7 Dec 2026, 21:36).
Deadline 15 Dec 2026. Agreed with Pavan on 7 Dec: SQLite allowed for the senders' local outbox only (MongoDB stays the
database), psutil allowed for CPU and memory figures, no email for now, HTTP kept on the private demo network with HTTPS
documented. No Docker, Kubernetes or PostgreSQL.

Order of work: the audit, then Priority 0 (each fix tested before the next), then the core of Priority 1, then testing and
documents. Cosmetic items last.

## Where each requirement stands (8 Dec 2026, night)

"Here" means in the build environment (Linux, Python 3.11 to 3.13, an in-memory MongoDB stand-in). "Laptop" means it
still has to be run on Pavan's Windows laptop. Nothing below is marked done on the laptop unless it was run there.

| # | Requirement | State | Main files | Tests | Still open |
|---|---|---|---|---|---|
| 1 | Secrets and packaging | done here | `scripts/make_release.py`, `rotate_keys.bat` | `test_release.py` (17) | laptop: `rotate_keys.bat` if the folder was ever shared |
| 2 | Per-event delivery | done here | `api.py`, `sender.py`, `outbox.py` | `test_ops_sender.py` | laptop run |
| 3 | No event loss | done here | `outbox.py` (SQLite, WAL, FULL) | `test_ops_sender.py` | laptop run |
| 4 | Collector checkpoint | done here | `collector/agent.py` | `test_ops_collector_checkpoint.py` (17) | laptop: the Windows reader and file lock |
| 5 | Mixed timestamps | done; research outputs byte-identical | `src/ifbaseline/reconstruct/graph.py` | `test_step8.py` | none |
| 6 | Rule settings | done here | `rules.py` (`LIMITS`, `check_params`) | `test_ops_rules_config.py` (25) | none |
| 7 | Evidence and retention | done here | `worker.purge_old`, `evidence_archive` | `test_ops_retention.py` (6) | real MongoDB run |
| 8 | Decided incidents | done here | `cases.py`, `api_cases.py` | `test_ops_incident_lifecycle.py` (5) | none |
| 9 | Cross-source correlation | done here | `identity.py`, `api_identities.py` | `test_ops_identity.py` (10) | laptop run |
| 10 | Live AI detection | done 13 Dec | `behaviour.py`, rule AI-BEHAVIOUR; attack paths in `paths.py` | `test_ops_behaviour.py` (9), `test_ops_paths.py` (4) | tested on a LANL replay (`results/live_replay_report.md`); not on labelled data from a real network |
| 11 | DNS anomalies | done here | `rules.py` (4 DNS rules) | `test_ops_dns.py` (8) | laptop with Sysmon |
| 12 | Network connection anomalies | done here | `rules.py` (5 NET rules) | `test_ops_network.py` (10) | laptop with Sysmon |
| 13 | Process anomalies | done here | `rules.py` (`_process`, exclusions), `api_cases.list_rules` | `test_ops_process.py` (8) | laptop with Sysmon or 4688 |
| 14 | Severity | done here | `cases.assess_severity` | `test_ops_severity_budget.py`, `test_ops_detection.py` | none |
| 15 | Late and out-of-order events | done here | `worker.later_events`, `cases.record_alert` | `test_ops_late_events.py` (6) | none |
| 16 | Alert budget | done here | `cases.notify`, `/stats/alerting`, `/stats/workload` | `test_ops_severity_budget.py` | none |
| 17 | Live reconstruction | done here | `graph.py`, `app/live.py` (`_graph_view`), `report.py` | `test_ops_graph.py` (7) | seen in a real browser here; laptop run |
| 18 | Authentication and sessions | done here | `portal/app.py` (`portal_sessions`), `security.py` | `test_ops_security_p2.py`, `test_ops_portal.py`, `test_ops_api.py` | laptop run |
| 19 | Role-based access | done here; every route checked | `security.PERMISSIONS` | `test_ops_security_p2.py` (all 44 routes x 3 roles + anonymous) | none |
| 20 | Event-source security | done here | `events.ALLOWED_TYPES`, `api._pin_host`, `api._refused_source` | `test_ops_security_p2.py` | none |
| 21 | API security | done here | `api.BodyLimit`, per-address limit, docs switch | `test_ops_security_p2.py` | none |
| 22 | Database reliability | done; real-database tests pass on the laptop (8 of 8, 8 Dec) | `open_key`, `active_key`, `backfill_open_keys` | `test_ops_security_p2.py`, `tests/integration` (8) | none |
| 23 | Privacy | done here | `collector/agent.restrict`, `LATERAL_COLLECT_*` | `test_ops_security_p2.py` | none |
| 24 | Deployment security | verified (7 Dec phone test); documented | `SECURITY.md`, `LAN_GUIDE.md` | `test_ops_control.py` | none |
| 25 | Monitoring and recovery | done here | `worker.resources`, `/metrics`, `/health/details` | `test_ops_security_p2.py`, `test_ops_console_p3.py` | laptop figures |
| 26 | Live dashboard | done here | `app/live.py` (LIVE / STALE, method label, warnings) | `test_ops_console_p3.py` | laptop run |
| 27 | Automatic warnings | done here | bell, pop-ups, sound, history, Open incident | `test_ops_console.py`, `test_ops_console_p3.py` | email not built (agreed) |
| 28 | Incident investigation | done here | Relationships tab, Why this severity, grouped reasons | `test_ops_graph.py`, `test_ops_console_p3.py` | none |
| 29 | Devices and integrations | done here | Sources page (pinned computer, quiet, refused) | `test_ops_console.py`, `test_ops_security_p2.py` | none |
| 30 | Employee portal | done here | sessions page, sign-out everywhere, admin sign-out | `test_ops_portal.py`, `test_ops_security_p2.py` | laptop phone run |
| 31 | Three modes | done here | `scripts/replay_lanl.py`, "Score replay" page name | `test_ops_replay.py` (6) | a full replay on the laptop |
| 32 | Local network deployment | verified on 7 Dec (phone test) | `LAN_GUIDE.md` | - | repeat with the new build |
| 33 | Automated testing | 363 tests; build environment (3.13) 355 passed, 8 skipped on 15 Dec; the 8 real-MongoDB tests passed on the laptop on 15 Dec; last full laptop run 11 Dec (342 tests then) | all tests | `TEST_REPORT.md` | a full laptop run of the 363 |
| 34 | Real MongoDB tests | 8 passed on the laptop, 8 Dec | `tests/integration/test_real_mongo.py`, `run_integration_tests.bat` | 8 | none |
| 35 | End-to-end scenarios | steps 1-8, 12, 13 run on the laptop 9 Dec | `LIVE_DEMO_GUIDE.md` | - | steps 9, 10, 14 |
| 36 | Performance | measuring script written; not measured | `scripts/measure_performance.py` | `test_ops_tools.py` (smoke test only) | laptop |
| 37 | Live AI validation | not applicable (10 set aside) | - | - | - |
| 38 | Research limitations | done | `RESEARCH_LIMITATIONS.md` | - | none |
| 39 | Academic documents | abstract done 8 Dec; report and paper wait for Pavan's go-ahead | - | - | report, paper |
| 40 | Technical documents | done | the 12 documents | - | update with laptop results |
| 41 | Windows compatibility | tested: the suite passes on Windows 11 with Python 3.14.5 (8 and 9 Dec); the collector with Sysmon ran there 9 Dec | - | `TEST_REPORT.md` | none |
| 42 | Clean releases | built and scanned here | `scripts/make_release.py` | `test_release.py` | none |

## Audit of the 42 requirements (7 Dec 2026, against the code, not the review's description)

Status words: **defect** (confirmed in the code), **partial**, **missing**, **verified** (implemented and tested),
**laptop** (needs checking on Pavan's Windows laptop), **optional**.

| # | Requirement | Initial state | Evidence in the code |
|---|---|---|---|
| 1 | Secrets and packaging | partial; laptop | The packages built here never held `.env`, logs, `run`, `.venv` (checked at every build). But the packaging script lived outside the project, there was no credential scan, and an archive made of the `lateral_v1` folder would carry `operational\.env`, logs and `_packages\*.zip`. Keys should be rotated on the laptop. |
| 2 | Per-event delivery acknowledgment | defect | `sender._deliver` treats any HTTP 200 as delivered; `api._ingest` answers 200 with a `rejected` list and only counts for the rest. |
| 3 | Event loss on crash | defect | Events wait in an in-memory queue; `_replay_spool` empties the spool file before re-sending. |
| 4 | Collector checkpoints | defect | A damaged checkpoint file crashes the collector at start (`json.loads`); a cleared or recreated log leaves the checkpoint above every record, so nothing is read again; overwritten records are not reported; no last-success time. |
| 5 | Mixed timestamps in `link_pairs` | defect | `exact = t.notna().all()`: one edge without an exact time sends every link to whole-hour precision. |
| 6 | Rule parameter validation | defect | `update_rule` checks only type and 0..100000; a working hour of 25 or a high threshold below the normal one is accepted. |
| 7 | Evidence lost in retention cleanup | defect | `worker.purge_old` deletes events older than the retention period even when an open incident refers to them. |
| 8 | Closed incidents changed by new activity | defect | `attach_to_incident` refreshes the alert's existing incident whatever its status; a closed incident can change and rise in severity. |
| 9 | Cross-source correlation | missing | The correlation key holds the provenance, so intranet and Windows activity never meet; no identity mapping. |
| 10 | Live AI behavioural detection | missing | Live detection is the 8 rules only; Isolation Forest runs on LANL data only. |
| 11 | DNS anomaly detection | missing | DNS queries arrive from Sysmon 22; no rule reads them. |
| 12 | Network connection anomalies | missing | Connections arrive from Sysmon 3; no rule reads them. |
| 13 | Process anomalies | partial | PROC-NEW (first run after 50 events of history) and PROC-DUAL-USE (name list); no frequency or context, no exclusions. |
| 14 | Severity classification | defect | `_refresh_incident` raises severity one level whenever two different rules fire, so high + any other rule = critical. |
| 15 | Late and out-of-order events | partial | Events are flagged late and rules use event time, but nothing is re-evaluated: a failure arriving after its success raises no alert. |
| 16 | Operational alert budget | partial | Alert dedupe (30 min), notification dedupe (10 min) and a minimum severity exist; no limits, throttling or workload figures. |
| 17 | Live attack reconstruction | partial | Chronological candidate sequence; no relationship graph, confidence or success/failure distinction. |
| 18 | Authentication and sessions | partial | Console sessions: expiry, logout and revocation on account change verified by tests. The intranet's session is a signed cookie, so one session cannot be revoked by itself; console address locks are shared by everyone using the console. |
| 19 | Role-based access | partial | Roles are enforced in the API and tested for the main routes; no test walks every route. |
| 20 | Event-source security | partial | Per-source keys, rotation and disabling exist; a source may send any event type, its host is not checked, and refused keys are not logged. |
| 21 | API security | partial | Safe error answers and plain-string filters exist; no request-size limit before the body is read. |
| 22 | Database reliability | partial; laptop | Unique event ids and indexes exist; backup and restore tested on the in-memory stand-in only; two workers could open twin incidents. |
| 23 | Privacy | partial | Secret-looking fields blanked, command lines scrubbed; no setting to stop collecting DNS or network events. |
| 24 | Deployment security | verified; laptop | Services bind to 127.0.0.1 by default, only port 5000 is opened for the phone test, MongoDB's address checked by setup; HTTPS documented (agreed). |
| 25 | Monitoring and recovery | partial | API, database, worker and source heartbeats exist; no rejected-event counts, notification latency, CPU or memory. |
| 26 | Live dashboard | partial | Redesigned 7 Dec; stale data is not marked as stale; no rule-versus-AI labels (no AI yet). |
| 27 | Automatic warnings | partial | Bell, unread count, pop-ups, sound setting, history, acknowledge; notifications do not link to their incident. |
| 28 | Incident investigation | partial | Details, timeline, sequence, notes, status, assignment, decision history, PDF; no relationship graph or correlation confidence. |
| 29 | Device and integration management | partial | Name, type, online state, last heartbeat, events; no delivered, rejected or pending counts, last successful collection. |
| 30 | Employee portal | verified | Responsive, roles, documents, profile, refusals, downloads, real events (tests and phone test). |
| 31 | Three operating modes | partial | Research and live modes exist; historical replay replays research scores, not events through the live pipeline. |
| 32 | Local network deployment | verified; laptop | Phone test passed on 7 Dec. |
| 33 | Automated testing | laptop | 134 tests pass here (Python 3.11-3.13); not run on the laptop's Python 3.14. |
| 34 | Real MongoDB integration tests | missing; laptop | All tests use mongomock. |
| 35 | End-to-end scenarios | partial; laptop | Several were done informally on 7 Dec; not run and recorded as a set. |
| 36 | Performance measurement | missing | |
| 37 | Live AI validation | missing | Depends on 10. |
| 38 | Research limitations | partial | Most were handled on 6-7 Dec; item 5 is still a defect. |
| 39 | Academic documents | missing | The report and paper do not describe v1; they wait for Pavan's go-ahead. |
| 40 | Technical documents | partial | README (research) and LAN_GUIDE exist; the rest are missing. |
| 41 | Windows compatibility | partial; laptop | Setup, start, the API, worker, intranet, console and collector ran on Windows 11 with Python 3.14.5 on 7 Dec; tests not run there. |
| 42 | Clean releases | partial | Release 1.0.0 frozen; the v1 package needs the packaging script, the scan and the separate editions. |

## Work log

**Item 1, secrets and packaging: done here; key rotation waits for the laptop.**
- `scripts/make_release.py` builds two zips from an allow-list, never from the working folder as it stands:
  `LATERAL_Academic_Edition_v1.0.zip` (research only, 135 files) and `LATERAL_Operational_Edition_v1.0_beta.zip`
  (research and live, 194 files). It never packs `.env`, `.venv`, logs, `run`, backups, outboxes, `_packages`,
  `releases`, `.git`, `.agents`, `.claude`, databases, `.evtx` files or key files.
- Before writing a zip it scans every packed file for a filled LATERAL secret setting, private keys, AWS, GitHub,
  Google and Slack tokens, a MongoDB address with a password, and long key-like tokens. Any hit stops the build. Both
  editions scanned clean.
- The console now runs without the live part (the Academic edition), with the research pages only.
- `rotate_keys.bat` (`lateral.py rotate-keys`) gives the intranet secret, the intranet's source key and the collector's
  source key new values, and records it in the audit log. It refuses while LATERAL is running. MongoDB has no password
  on the demo laptop (it listens on 127.0.0.1 only), so there is nothing to rotate there; the script says so.
- Tests: `tests/test_release.py` (17) and the rotation test in `tests/test_ops_control.py`.
- Still open: Pavan has to run `rotate_keys.bat` on the laptop (LATERAL stopped) if the `lateral_v1` folder was ever
  zipped and shared.

**Items 2 and 3, per-event delivery and no loss on a crash: done and tested here; not yet run on the laptop.**
- The cause: the intranet and the collector counted a batch as delivered on any HTTP 200, but LATERAL answers 200 even
  when it refused some events in the batch. Waiting events sat in memory, and the old spool file was emptied before
  its events were sent again, so a crash at the wrong moment lost them.
- Each sender now keeps a SQLite outbox on disk (`operational/outbox/<name>.sqlite3`; WAL journal, `synchronous=FULL`,
  every change in one transaction). An event is written there first and removed only when LATERAL confirms it, as
  accepted or as a duplicate.
- LATERAL's batch endpoint now checks each event on its own and answers with one result per event: accepted,
  duplicate or rejected with a reason. The reason names the field, never its value. One bad event no longer turns the
  whole batch into a 422.
- A refused event goes to the outbox's dead-letter table with the reason. It is counted as refused, never as delivered.
- Network errors, 401, 429 and 5xx keep the events and retry later, with a pause that doubles up to 5 minutes (plus
  or minus 20 % so senders don't retry in step). A 413 or 422 on a whole batch splits it in half until the bad event
  is found.
- A crash after LATERAL stored a batch but before the answer arrived is safe: the events are sent again and LATERAL
  reports them as duplicates (same `source_event_id`), so nothing is stored twice.
- The collector writes events to the outbox before it moves its checkpoint, then sends what it can.
- On first start each sender moves any events left in the old spool file into the outbox (the file is renamed
  `.imported`).
- The intranet's `/healthz` now shows only the number of waiting and refused events, not the full delivery figures,
  because anyone on the network can open it.
- The console's Devices and sources page has a second table, Delivery: stored, refused, waiting at the source, last
  delivery, and what the source last said.
- Tests: `tests/test_ops_sender.py` (8 new): per-event results; one bad event in a batch; restart with waiting events;
  lost reply, which gives duplicates and no double storage; the retry pause; splitting on 413; a wrong key keeps
  events; import of the old spool; 8 threads writing 320 events at once. Plus the outbox versions of the intranet and
  collector tests and a console test for the Delivery table.
- Mutation check: with the old rule put back (any 200 means delivered), 2 of the 8 new tests fail.
- Full suite: 161 passed (7 Dec, 21:52, Python 3.13 here; every changed file also parses under Python 3.11).
- Seen working in the sandbox: the intranet sent 32 events through the outbox over real HTTP, and the Delivery table
  showed 32 stored, 0 refused, 0 waiting.

**Item 4, the collector's checkpoint: done and tested here with a stand-in for the Windows logs; the Windows reader
itself (`winlog.oldest_record`, the file lock) still has to run on the laptop.**
- The checkpoint file now holds, per log, the last record read and the oldest record the log held, plus the time of the
  last successful read and a list of gaps. The first format (`{"Security": 12}`) is carried over without a gap.
- A damaged or invalid checkpoint no longer stops the collector at start: the file is kept aside as
  `collector_checkpoint.damaged-<time>.json`, reading starts from the newest records, and a "checkpoint damaged" gap
  says that records written while it was stopped may not have been read.
- A cleared or recreated log is noticed in two ways: its newest record is below the checkpoint, or its oldest record
  number went back (record numbers never go back otherwise; this catches a log that was cleared and has since grown
  past the old checkpoint). The collector reads the new log from its start and records a "log cleared" gap.
- Found while doing this, not in the list: the collector named events after their record number only (`sec-10`).
  After a log is cleared the numbers start again, so new events would have been taken for duplicates of old ones and
  dropped. Event names now include the record's own time (`sec-10-20261207123456123456`).
- Records a full log overwrote before they were read are counted ("records 6 to 49 were overwritten") and reading goes
  on from the oldest record still there.
- A stop longer than a minute is recorded as "not running", from the last successful read to the restart. A restart
  without a read in between does not record the same stop twice.
- A log that becomes unreadable (permission lost, for example) opens an "unreadable" gap that closes when it can be read
  again. A poll that raises opens a "failing" gap and shows the error until a poll works. Sysmon that was never
  installed is not a gap.
- Only one collector can use a checkpoint: it holds an exclusive lock on `collector_checkpoint.lock`; a second one
  refuses to start. The checkpoint is written to a temporary file, flushed to disk, then swapped in.
- The checkpoint still moves only after the events are in the outbox; if writing them fails, it stays where it was.
- The heartbeat now carries the last read time, the current error and the last 20 gaps. The console's Devices and
  sources page shows "Last read" in the Delivery table and a Collection gaps table.
- Tests: `tests/test_ops_collector_checkpoint.py` (17): each gap kind, every damaged-checkpoint shape, the first format,
  two collectors, a failed write, and the console's gaps table. Mutation checks: with the old event names the
  cleared-log test fails; without the log check, 4 tests fail.
- Full suite: 178 passed (7 Dec, 22:06). Seen in the sandbox with a sample heartbeat: the gaps table shows the three
  kinds sent, newest first.

**Item 5, mixed timestamps in `link_pairs`: done. The research results are unchanged (checked, not assumed).**
- The cause: `exact = t.notna().all()`. One edge without an exact time sent every link to whole hours, so a link that
  was impossible in seconds (the departure ten minutes before the arrival, in the same hour) could be made.
- Each link is now timed on its own: in seconds when both of its logins have an exact time, in whole hours only when
  one does not. The output has a new column `exact`, and `t`, `t2` follow it. Links impossible in time are never made:
  a departure before the arrival (in seconds, or in an earlier hour) or more than 6 hours after it.
- An arrival must be a successful login (as before). A departure made only of failed attempts still counts, but the
  link is now lower-confidence with the reason "failed attempts only". Every reason that applies is listed (before,
  only the first was shown).
- The console's link table formats each link's times by its own `exact` flag.
- Checked on the real data: every edge in the project's data has an exact time. Step 8 was rerun with the old and the
  new code, and step 8b with the new code: all 10 step 8 files and both step 8b files are byte-identical to each other
  and to the stored results. On every split, method and join option the console offers, the links and campaigns are
  identical; the only difference is more links marked lower-confidence through the new reason, and only when joining
  through any new login pair (strong edges, the console's default, always succeed, so they are unchanged).
- Tests: 4 new in `tests/test_step8.py` (mixed times, per-link fallback, impossible order in hours, failed attempts and
  combined reasons). Against the old code, 3 of them fail; the fourth checks what was already right.
- Full suite: 182 passed (7 Dec, 22:26).

**Item 6, rule settings: done and tested; seen working in the sandbox console.**
- The cause: `update_rule` only checked that each number was between 0 and 100,000, one setting at a time, so a working
  hour of 25, an offset of 331 minutes or a "high" count below the normal threshold were saved.
- Each rule now has its own limits (`rules.LIMITS`), for example windows 1 to 1440 minutes, hours 0 to 23, offsets
  -720 to +840 minutes in steps of 15, burst thresholds from 2, at most 100 program names. `rules.check_params` checks a
  rule's complete settings (the saved ones with the change applied), so relationships are checked too: "high at" must be
  above the threshold, start and end hour must differ, and the new-device history cannot be longer than events are kept
  (90 days by default).
- A refused change saves nothing: not the setting, not the severity or on/off sent with it, no new version, no audit
  entry. The message names every problem at once.
- Program names and PowerShell options are stored trimmed, in lower case and without repeats, because the rule compares
  them in lower case (before, `CertUtil.exe` typed in the console would never have matched).
- Working hours may now run past midnight (start 22, end 6). Before, such settings flagged every sign-in.
- A rule whose stored settings are invalid (changed in MongoDB directly) is left out by the worker with an error in the
  log, instead of stopping detection.
- The console's number boxes take each rule's own range from the API with a help line; before, every box started at 0,
  so a negative time zone offset could not be entered at all.
- Tests: `tests/test_ops_rules_config.py` (25). With the threshold relationship check removed on purpose, 3 fail.
- Full suite: 207 passed (7 Dec, 22:44).

**Item 7, evidence and the retention clean-up: done and tested here; not yet run against the laptop's MongoDB.**
- The cause: `worker.purge_old` deleted every processed event older than the retention period (90 days), including
  the events an incident's alerts point to, so an old incident and its PDF report lost their evidence.
- Alerts in this code are never closed, so "open work" is judged by the incident: new, open or investigating.
- Evidence of an incident still under investigation is never removed. If any alert of an open incident cites an event,
  the event stays, even if a closed incident cites it too.
- Other evidence (cited by alerts of decided incidents, or by alerts without an incident) is first copied to a new
  collection, `evidence_archive`, with the alerts and incidents that cite it, the time and the reason; only then is it
  removed from the live table. Alerts keep their `event_ids` and record how many were archived
  (`evidence_archived`, `evidence_archived_at`).
- Events no alert cites are removed, as before. Recent events, and events not yet processed or failed, are never
  touched.
- The alert and incident pages and the PDF report read evidence from the live table or the archive, marked
  "archived", in the same order as before; the incident says how many came from the archive.
- Each run is recorded (`system_settings.retention_last_run` and an audit entry), and the Settings page shows the last
  run and the size of the archive. The archive itself is never cleaned up automatically; that is stated on the page.
- A run stopped between copying and removing is safe to repeat: the archive is keyed by event id, so a second run
  makes no second copies.
- New index on `alerts.event_ids`; `evidence_archive` has a unique index on `event_id` and a MongoDB validator.
- Tests: `tests/test_ops_retention.py` (6). With the open-incident protection removed, 4 fail; with archiving
  removed, 2 fail.
- Full suite: 213 passed (7 Dec, 22:58).

**Item 8, decided incidents: done and tested; seen in the sandbox console.**
- The cause: an alert stays "active" for 30 minutes, and new evidence was added to it even after its incident had been
  decided; the incident was then recalculated, so a dismissed incident could change and rise in severity with no record.
- New evidence never goes into an alert whose incident is decided (confirmed, dismissed, inconclusive, resolved,
  closed). It goes into a new alert, and, if serious enough, a new incident that lists the decided one under
  `related_incidents` (same account or computer, decided within the last 7 days). The decided incident gets one line
  in its history saying which incident the new activity opened; none of its fields change. The worker also refuses to
  recalculate a decided incident.
- A decided incident refuses ordinary changes (back to open, severity, assignment) with a 409 and a message. Notes are
  still allowed, and so is moving it to another decision with a reason.
- Every decision is kept (`decisions`, newest last) and every status change is recorded (`status_history`: from, to,
  who, when, reason).
- Reopening is its own step, `POST /incidents/{id}/reopen`, for administrators only (new permission
  `incidents:reopen`), with a reason. It puts the incident back under investigation, keeps the earlier decision in the
  history, writes an audit entry, and refuses an incident that is already open.
- Console: a decided incident shows a decision form and, for administrators, a reopen form; the History tab shows the
  status history; a new incident names its related decided incident.
- Decision taken without asking (a simple choice under the standing rule): reopening is for administrators only,
  because the list asks to prevent unauthorised reopening. Analysts can still add notes and change the decision.
- Tests: `tests/test_ops_incident_lifecycle.py` (5). With the old behaviour put back, 2 fail.
- Full suite: 218 passed (7 Dec, 23:08).

**After priority 0 (7 Dec, 23:20).**
- `start.bat` now brings the database set-up up to date on every start (`init_db`: new collections such as
  `evidence_archive`, new indexes and validators; nothing is dropped). Before, only `setup.bat` did, so an updated
  laptop would have run without the archive's index and validator.
- The full suite (218) also passed on Python 3.11.18 and 3.12.3, in separate environments with the pinned packages
  (one warning, from Starlette's test client about httpx, not from LATERAL). Not run on Windows or Python 3.14.
- `CHANGES_FROM_1.0.0.md` recomputed against the 1.0.0 demo zip: 121 same, 12 changed, 68 new, 0 removed.
- Packages rebuilt and each tested from a fresh unzipped copy: the Operational edition (201 files) passed all 218
  tests; the Academic edition passed its 82 research tests. Found while doing this: the Academic edition carried
  `scripts/make_release.py` and `tests/test_release.py`, which build packages from the full project and failed inside
  the Academic edition; both are now left out of it (133 files).

**Priority 0 is done here (items 1 to 8).** What still needs the laptop: rotating the keys, the Windows log reader and
the collector's file lock, and a run against the real MongoDB (its validators, which the test database does not
enforce).

## Priority 1

**Item 9, cross-source correlation: done and tested here; seen in the sandbox console. Not yet on the laptop.**
- The cause of the gap: incidents were keyed on entity type, entity and provenance, so the same person's intranet and
  Windows activity always landed in separate incidents, however clearly they belonged together.
- New: verified identities (`lateral_ops/identity.py`, `lateral_ops/api_identities.py`, collection `identities`). An
  administrator records which intranet accounts, Windows accounts, Windows computers and intranet browsers belong to one
  person, each with how it was verified. An account or device can belong to one person only; a second claim is refused.
  Removing a link keeps it on record, marked removed with a reason. Every change is in the audit log.
- Alerts are joined across sources only through these links: a verified account gives a high-confidence link; a
  registered computer or intranet browser used by an account that is not the person's gives a medium-confidence link,
  with the warning that someone else may have used the device. A shared IP address or a coincidence in time never joins
  anything. Provenance was not simply removed: an identity incident's key is `identity|<id>|<environment>`, and only
  live data is ever joined to a person, so test fixtures and replayed research data stay in their own incidents.
- Correlation now checks event times both ways (an alert whose events ended more than an hour before an incident began
  no longer joins it); before, a late alert could join a later incident.
- Every join is recorded on the incident (`links`: alert, source, account or device, basis, confidence, evidence in
  words, time). The console shows them in a new "Why together" tab with the evidence in full, the incident header names
  the person and the sources, and the PDF report has a "Why these alerts are together" section. Incident evidence is
  marked direct, device-level or related through the person's links.
- Console: a new People and devices page (analysts read, administrators change). Intranet browser references come from
  the intranet's Profile page; computer names from Windows Settings.
- Alerts now keep the intranet browser reference (`device`) of their first event.
- Not done, on purpose: no automatic guessing of links (by IP address, name similarity or timing). An incident opened
  before a person's links were added is not merged afterwards.
- Tests: `tests/test_ops_identity.py` (10). Breaking the identity lookup fails 5 of them; a one-way time check fails 1;
  joining test data to a live person fails 1. The PDF text check needs `pypdf`, which is not a LATERAL requirement, so
  it is skipped where pypdf is missing (it ran here).
- Full suite: 232 passed on Python 3.13; 231 passed and 1 skipped (that PDF check) on 3.11.18 and 3.12.3 (8 Dec, 19:10).

**Item 10, live AI-based anomaly detection: set aside by decision (8 Dec, 19:03).** Pavan does not want his laptop's
own activity used as training data, and there is no other real normal activity to learn from. Following the list's own
rule ("if sufficient live AI training data is unavailable, preserve the working live rule-based detection and document
the AI validation limitation"), live detection stays rule-based. The Isolation Forest remains in the research part, on
the public LANL data, and is never fed live one-minute features. Nothing in the console or the documents may say the
live part uses a trained model. A model trained only on scripted demo activity was not built: it could be shown but not
honestly validated.

**Item 11, DNS anomaly detection: done and tested here (synthetic lookups in the test database); not yet on the laptop.**
- Four new rules on Sysmon DNS lookups (event 22), each judged against the same computer's own past and each with
  limits on the Detection rules page:
  - `DNS-BURST` (low): lookups in 5 minutes at least 300 and at least 4 times what the computer makes in a typical active
    hour, scaled to 5 minutes, over the past 7 days. Medium at twice both. No verdict without 500 earlier lookups.
  - `DNS-MANY-DOMAINS` (low): 150 or more different domains in 10 minutes.
  - `DNS-NEW-DOMAINS` (informational): 25 or more domains in 10 minutes that the computer had not looked up in 30 days.
    Informational alerts never open an incident by themselves, so a new domain, or a few, is never treated as proof; the
    alert joins the computer's open incident as context.
  - `DNS-NEW-PROCESS` (informational, low when the program is on the PROC-DUAL-USE list): a program's first DNS lookup on
    the computer, once the computer has 500 earlier lookups.
- Each reason gives the numbers, the usual rate, example domains and the busiest programs. An alert keeps at most 50
  events as evidence; the reason has the full count.
- "Correlate with other events": the alerts are about the computer, so they join its incident, or the person's through
  a registered computer (item 9).
- The history-length check now applies to every rule with `history_days` (it cannot look back further than events
  are kept).
- New indexes on host, event type and time, and on host, event type and domain. Active hours are counted in the
  database (an aggregation), not by reading the events back; a first version that read them back was far too slow.
- Limits: one alert per rule per computer while it is active (an existing design), so a second program's first lookup
  extends the same `DNS-NEW-PROCESS` alert and its reason shows the latest program. The rules need Sysmon with DNS
  logging; on the laptop, their reasons name domains the computer looked up.
- Tests: `tests/test_ops_dns.py` (8). Removing the baseline comparison and allowing one new domain to alert fail 3 of
  them. Full suite: 240 passed (8 Dec, 19:40, Python 3.13).

**Item 12, network connections: done and tested here (synthetic connections); not yet on the laptop.**
- Five rules on outgoing Sysmon connections (event 3); incoming ones are ignored. Each compares the computer with its own
  past and gives no verdict without enough history. NET-BURST (connections in 5 minutes against the usual rate, the same
  check as DNS-BURST, now one shared function), NET-MANY-DESTS (100 different addresses in 10 minutes; a level higher
  when 25 or more are on the local network, a sweep), NET-NEW-DESTS (informational: 25 destinations new in 30 days),
  NET-NEW-PROCESS (a program's first connection on the computer; low for programs on the PROC-DUAL-USE list),
  NET-ADMIN-PORT (a program's first connection to a remote-administration port, 445, 135, 139, 3389, 5985, 5986 or 22, on
  a local address; a level higher for PROC-DUAL-USE programs).
- Correlation with process evidence: the program's latest start on that computer in the day before is added to the
  alert's evidence, and the reason says when and by what it was started. Network and process alerts about one computer
  share its incident; through a registered computer they join the person's (item 9).
- No reason mentions bytes, packets or volume; NET-BURST's description says it counts connections, not data.
- Found while testing: an alert grouped by rule and computer kept only its newest reason. A grouped alert now keeps
  every reason with its time and severity (`reasons`, up to 50) and counts its occurrences; the alert page shows them.
- Tests: `tests/test_ops_network.py` (10). Mutations: treating every address as local fails 3; dropping the local-address
  check on admin ports fails 1; losing the program-start evidence fails 1.

**Item 13, process rules: done and tested here.**
- PROC-DUAL-USE now looks at the computer's habit: a tool the same parent started at least 5 times in 14 days is
  informational ("familiar here"); one started by a program that opens documents or web pages (Word, Excel, Outlook,
  a browser and others, an editable list) is raised a level; otherwise low. The reason names the parent, the account,
  the earlier runs, the integrity or elevation and the (scrubbed) command line.
- New PROC-NEW-PARENT (informational; low when the parent opens documents or web pages): a program the computer ran at
  least 20 times was started by a parent it never had there, for example cmd.exe started by Word.
- Exclusions: PROC-DUAL-USE, PROC-NEW and PROC-NEW-PARENT take an `exclude` list (a program, or parent>program). An
  excluded event is still stored; each one left out is counted (`rule_counters`) and the rules page shows the count.
- Upgrade safety: `seed_rules` adds settings introduced by a new version to rules already stored in MongoDB, keeping
  every value an administrator changed. Without this the worker would have refused the laptop's stored PROC-DUAL-USE
  (missing settings) and left it out.
- No process alert says "malicious" or "confirmed"; a test checks the wording.
- Tests: `tests/test_ops_process.py` (8); five mutations, each caught.

**Item 14, severity: done and tested here.**
- The defect: two different rules on one account raised the incident a level, so high plus any rule became critical,
  even when both rules read the same failed sign-ins.
- `cases.assess_severity`: an incident starts at its strongest alert and rises one level only when at least two
  independent kinds of evidence agree (alerts that share any event count once, as their strongest alert's kind; sign-in
  context such as off-hours never counts) and there is a consequence (a success after failures, downloads), an important
  account, computer or document (the administrators' lists, an intranet administrator, a restricted document), or a
  verified high-confidence link between sources. Critical therefore needs a high alert to start from.
- Every incident stores the factors in words (`severity_factors`), shown under Why this severity and in the PDF.
- Fixed at the same time: a severity an analyst set was overwritten by the next alert. It now stands until new evidence
  raises LATERAL's own assessment above what it was when the analyst set it; the history says when that happens.
- The intranet now tells LATERAL the signed-in person's role and each document's access level, for the importance check.
- Changed result: repeated failures followed by a success is now high, not critical (one kind of evidence). The incident
  title no longer says "suspicious" for low alerts ("Several related activities").
- Tests: 5 in `tests/test_ops_severity_budget.py` plus the updated detection test. Mutations: removing the independence
  check fails 4; the shared-event grouping is caught by a network test.

**Item 15, late and out-of-order events: done and tested here.**
- The defect: rules counted by event time but nothing looked back, so failures delivered after their success never
  made "success after repeated failures".
- After an event is checked, the worker finds events of the same account (or computer, for DNS and connections) that
  happened after it within the rules' windows but were checked before it arrived, checks them again, and keeps a result
  only if the late event takes part in it. An alert that gains nothing is left untouched, so a re-check or a retry makes
  no duplicate alert, reason or notification. The incident history records each correction with the delay.
- Tests: `tests/test_ops_late_events.py` (6), including a burst delivered backwards (one alert, not six). Two of four
  mutations were not caught, and they cannot be: the "affected" filter and the "received earlier" filter are already
  implied by the queue order and the no-change rule, so the code behaves the same without them. They stay as guards.

**Item 16, alert budget: done and tested here.**
- High and critical warnings are always shown. Low and medium ones are limited to 20 an hour (a setting); past that they
  are grouped into one notification an hour that counts them and lists their alerts. Every alert is kept.
- Every outcome is counted per hour (`notification_stats`: shown urgent, shown routine, repeated, grouped, below the
  minimum); `GET /stats/alerting` gives them beside the number of alerts raised. `GET /stats/workload` gives open
  incidents by person and status, alerts waiting, acknowledgements and decisions per person, the median time to
  acknowledge and the oldest unassigned incident. `GET /alerts?order=priority` lists the most severe first.
- Tests: in `tests/test_ops_severity_budget.py`.

**Item 17, live reconstruction: done and tested here; seen in a browser here.**
- `graph.py` builds each incident's relationship graph from its evidence (archive included): accounts, addresses,
  intranet browsers, computers, programs, documents and destinations. Each edge is direct (counted events, with their
  ids) or inferred (a verified identity link: high for accounts, medium for devices); successful, failed and refused
  attempts are separate edges; each has a confidence and a sentence saying why. A note says it is a candidate picture
  and does not show movement between computers or an attack; another note names computers several accounts used.
- Console: a Relationships tab with an interactive drawing (hover or keyboard focus highlights a box's links, pointing
  at a line shows why it is there), written into the page with no outside library, and the same relationships as a
  table. API: `GET /incidents/{id}/graph`. PDF: a Relationships section.
- Tests: `tests/test_ops_graph.py` (7); three mutations, each caught.

**Priority 2 (items 18 to 25): done and tested here.**
- 18: intranet sessions have a server-side record; a session ends at sign-out, from "Sign out everywhere else" on My
  account, or when an intranet administrator signs the person out on the People page, and a copied cookie of an ended
  session no longer works. The first-administrator script refuses a second run.
- 19: a test walks all 44 API routes: anonymous callers get 401, each role gets 403 exactly where its permissions say.
- 20: each kind of source may send only its own event types; a Windows source is tied to its registered computer, or
  pinned to the first one it reports (audited), and other computer names are refused (names compared without domain
  or case, because Windows writes both forms); refused keys are counted per address and hour and audited at most once
  per address every 10 minutes, with a 12-character fingerprint of the key's hash.
- 21: bodies over 2 MB are refused with 413 before they are read (FastAPI turns a failed body read into its own 400, so
  the limit replaces the application's answer); one address may make 1,200 console requests a minute; query operators
  cannot be smuggled in (tested); `/docs` can be switched off.
- 22: a unique "current" key on open incidents (`open_key`) and active alerts (`active_key`) stops two workers from
  making twins; the clash is read from the data, because the error text differs between MongoDB and the stand-in.
  Deciding an incident releases the keys of the incident and its alerts at once, so new activity never touches them;
  reopening takes them back if free. Old data gets keys when the worker starts. The real-database tests are in
  `tests/integration` (8: connection, validators, unique indexes, two workers at once, persistence, an unreachable
  database, backup and restore, an interrupted event).
- 23: `LATERAL_COLLECT_PROCESSES`, `_NETWORK`, `_DNS`, `_COMMAND_LINES` stop the collector from collecting a kind at all;
  the Sources page shows what is not collected.
- 25: the worker reports its CPU and memory and the computer's (psutil, now in the requirements); the API reports its
  own; metrics have the processing and warning delays, refused events and refused keys, and a quiet flag for a connected
  Windows source that sent nothing for 30 minutes.
- Tests: `tests/test_ops_security_p2.py` (18); five mutations, each caught.

**Priority 3 (items 26 to 31): done and tested here.**
- Dashboard: LIVE or STALE beside the threat level, with the reasons when stale; a warnings-in-24-hours number; a line
  saying detection is rule-based and live AI is not in use. Alerts have a Method column and say "rule-based detection"
  on their page; a grouped alert lists every occurrence. Notifications have an Open incident button and show grouped
  counts. System health shows delays, queue, refused counts, CPU and memory, the warning budget and the workload.
  Settings has the routine budget and the important accounts and computers. Sources show the pinned computer.
- Historical replay (item 31): `operational/scripts/replay_lanl.py` sends recorded LANL sign-ins in time order through
  the live pipeline under a replay source (provenance `replay-lanl`, never joined to live people): the project's hourly
  edges (one event per account, source and destination per hour) and the red-team sign-ins (LANL's own file if present,
  otherwise the shipped hourly table). New rule AUTH-NEW-HOSTS (medium): an account signing in to 4 or more computers in
  an hour that it had not used in 30 days, given 20 earlier sign-ins. The research page "Live replay" is now "Score
  replay" (its address is kept, for bookmarks).
- Tests: `tests/test_ops_console_p3.py` (7), `tests/test_ops_replay.py` (6).

**Priority 4 (items 33 to 42).**
- 33: the full suite run on Python 3.11, 3.12 and 3.13 (`TEST_REPORT.md`). pypdf added to the requirements, so the PDF
  checks run instead of being skipped.
- 34: written, cannot run here (MongoDB's download servers are blocked from the build environment). Run
  `operational\run_integration_tests.bat` on the laptop.
- 35: `LIVE_DEMO_GUIDE.md` lists the 14 scenarios with the automated test behind each and a column for what is seen on the
  laptop.
- 36: `operational/scripts/measure_performance.py` measures on the running stack and writes the results; no performance
  figure has been measured yet.
- 38, 40: `RESEARCH_LIMITATIONS.md` and the technical documents.
- 42: both editions rebuilt and scanned (see the end of this file and `CHANGELOG.md`).

**Abstract (asked 8 Dec, 18:47):** Pavan's old abstract (`Abstract_isolation.docx`, kept in outputs/_inputs) is to be
rewritten for the finished project, in the same layout, after the remaining items are done.

**8 Dec 2026, morning: two problems Pavan found while testing on the laptop (both fixed, tested, seen in the sandbox).**
- *Ten wrong intranet passwords locked every account on that phone.* The lock counted failures per username and per
  address with the same limit, so asha's 10 failures from the phone also refused vikram's right password from the same
  phone for 15 minutes. A phone, or an office behind one router, reaches LATERAL from one address. Now wrong passwords
  lock only that account; the address limit is separate and much higher (30 on the intranet, 20 on the console) and only
  catches one device guessing across many accounts. The intranet's account limit is now 5 (it was 10), the same as the
  console's: within the Windows security baseline (10) and the CIS benchmark (10 or fewer), and it locks the account at
  the same moment the 5-failure alert fires. The message says how many minutes are left and that other accounts can
  still sign in. Attempts on a locked account are still sent to LATERAL ("account locked"), so someone who keeps trying
  still raises the alert to high at 10. Consequence: one account can no longer show both sign-in alerts at once (the
  guesser must succeed within 4 tries), so that incident is now high, not critical.
- Found while fixing it (my mistake, never released): the first version of the new lock crashed on a locked account
  (a time with and without a zone); the sandbox run showed it, and a test now covers the locked path.
- *The alert sound played only once.* Streamlit plays an autoplaying sound only the first time it sees that sound, and
  every beep was the same sound, so only the first alert of a session beeped (or none, after the Settings test button).
  Each beep now gets its own label. Checked in Chromium with Chrome's normal autoplay rule: both beeps of the test
  (medium at 5 failures, high at 10) played in full; before the fix the second was silent.
- Not changed, on purpose: the detection thresholds (5 failures for an alert, 10 for high; 3 failures followed by a
  success is already a high alert). They are settings on the Detection rules page.
- On the laptop: `operational\.env` was copied from the old template and says `LATERAL_PORTAL_LOGIN_MAX_FAILS=10`; it
  must be changed to 5, or the old limit stays.
- Tests: 4 new or rewritten for the lock, 1 for the sound (fails without the fix). Full suite: 222 passed on Python
  3.11.18, 3.12.3 and 3.13.

**9 Dec 2026, morning: the laptop demo, the console's finish, and four fixes.**
- Demo checklist on the laptop (`LIVE_DEMO_GUIDE.md`): steps 1 to 8, 12 and 13 done, results in its last column. Step 11
  cannot be done as written (`stop.bat` also stops the intranet); the guide now says how. Steps 9, 10 (Windows password,
  collector with Sysmon) and 14 still to do.
- Found on the laptop and fixed: (1) the fifth wrong intranet password locked the account but said only "wrong"; it now
  says the account is locked (`portal/app.py`, test in `test_ops_portal.py`). (2) Importing the worker opened the real
  `operational/logs/worker.log`, so a test that breaks a rule on purpose showed up there as a failing event; the worker
  now opens its log only when it runs (`worker._log_to_file`, test in `test_ops_detection.py`). (3) The performance script
  took its delays from the health page, which mixes in any recent activity; it now uses its own run's events, alerts and
  notifications only (`measure_performance._delays`, test in `test_ops_tools.py`). (4) On narrow screens the dashboard's
  board crushed names and the incident chain squeezed its steps; both now stack.
- Console finish (Pavan's request: it looked basic beside the Corvane intranet): a styles-only layer in
  `streamlit_app.py` (FINISH, dark theme only; the print theme is unchanged): blueprint grid background, IBM Plex Serif
  page titles (fonts added to `static/fonts`, OFL), amber rule under titles and brand, panels lit from above, numbers that
  no longer break across lines, tabs, buttons and the sign-in card. No page logic changed; the console tests pass.
- Also found on the laptop: (5) CPU of the worker and the API always read 0% (a new psutil handle per reading); now one
  handle per process. (6) With the collector and Sysmon, 9,901 events were waiting and LATERAL answered 429; only the
  refused batch paused, so the collector sent the next batch every 1 to 2 s. The sender now pauses as a whole (doubling,
  up to 5 min) and LATERAL's 429 carries Retry-After: 60. Nothing was lost; every event waited in the outbox.
- Performance measured twice on the laptop and the backup restored afterwards (`TEST_REPORT.md`).
- Full suite here: 316 passed, 8 skipped (Python 3.13). On the laptop, before fixes 5 and 6: 312 passed, 10 skipped.
- Demo accounts `demo.analyst` and `demo.viewer`, and a test source for the performance run, were made on the laptop;
  their passwords and key are in `operational\logs\demo_accounts_2026-12-09.txt` (laptop only). Backup before the
  performance run: `operational\backups\lateral-20261209-072643.zip`.

**9 Dec 2026, 8 am: review of the whole project, and what was fixed.** Every finding, fixed or not:

| # | Finding | Kind | State |
|---|---|---|---|
| R1 | New alerts appeared only at the console's next timed refresh (5 s); the alert and incident pages never refreshed by themselves | working | Fixed: `GET /api/v1/changes`, asked every second by the bell; the open list page redraws when it changes. Worker idle wait 0.5 s to 0.2 s |
| R2 | The worker checks about 170-190 events a second on the laptop; with Sysmon (about 18,000 events in 10 minutes) the queue grew to 6,000 and, checked in arrival order, a sign-in waited behind it | design | Partly fixed: sign-ins, intranet activity and program starts are now checked before Sysmon connections and DNS lookups (`events.priority_of`, claim order, test), so their alerts do not wait for a backlog. The worker's own speed is unchanged; a backlog of bulk telemetry still takes minutes to clear |
| R3 | A sender told "slow down" sent its next batch a second later | working | Fixed (sender pause, Retry-After) |
| R4 | CPU of worker and API always read 0% | working | Fixed |
| R5 | pypdf 6.17.0 (used by the tests to read PDFs) had 25 published vulnerabilities | security | Fixed: 6.21.4; pip-audit finds none in either lock file |
| R6 | A typed username could put markdown (an image link) into warning pop-ups; one note on People and devices printed names unescaped | security | Fixed, with a test |
| R7 | The fifth wrong intranet password did not say the account was locked | working | Fixed |
| R8 | Test runs wrote into the real worker log | working | Fixed |
| R9 | `D:\Downloads\lateral_v1.zip` (7 Dec) contains `operational\.env` with the keys and the whole `.venv` | security | Not a code fix: keep it private or delete it; if it was ever shared, run `rotate_keys.bat` |
| R10 | MongoDB runs without a password; anything running on the laptop can read or change LATERAL's data, the audit log included | security | Accepted for the single-laptop demo (it listens on 127.0.0.1 only); `SECURITY.md` says how to switch authentication on |
| R11 | The intranet uses plain HTTP; on the phone demo, demo passwords cross the Wi-Fi unencrypted | security | Accepted (made-up accounts, private network), documented since 7 Dec |
| R12 | The console signs out on every reload or typed address | design | Kept on purpose (no token in cookies or URLs); documented |
| R13 | The collector parses Windows event XML with the standard library (bandit B314) | security | Low: the XML is produced by Windows from local logs, without a DTD; Python's parser does not resolve external entities |
| R14 | Incidents opened before the 8 Dec severity change (INC-0006, INC-0008) keep their old "critical" and titles | data | Left as recorded history; new incidents use the new rules |
| R15 | Research results: the one-line rule beats the forest; the main sample used the red team file | research | Not a defect: reported as negative results in `RESEARCH_LIMITATIONS.md` and the console |
| R16 | No live AI model | scope | Closed on 13 Dec: behaviour model added (item 10); tested on a LANL replay, not on labelled data from a real network |
| R17 | The two release zips and `lateral_v1_new` were older than `lateral_v1` | packaging | Fixed 9 Dec: both editions rebuilt in `releases\` (credential scan clean; from a fresh unzip, Operational 319 passed and 8 skipped, Academic 82 passed); `lateral_v1_new` brought in line |
| R18 | On a narrow window the dashboard's five figures ran into each other | UI | Fixed |
| R20 | A program alert filed under the computer (PROC-NEW-PARENT, cmd.exe started by runas.exe) went to the computer's incident, while the sign-in alerts of the same minutes went to the person's: one activity in two incidents | correlation | Not fixed before 13 Dec (a correlation change); the person's incident and the computer's incident each name the other's computer and account, and an analyst sees both |
| R19 | The release credential scan stopped on an example MongoDB address with a password in `SECURITY.md` | docs | Fixed (reworded); the scan worked as intended |

Full suite here after these fixes: 318 passed, 8 skipped.

**9 Dec 2026, afternoon: the eighteen console improvements.** Asked for at 11:06 with a priority on each.

| # | Asked for | Priority | State |
|---|---|---|---|
| U1 | Global search | High | Done: sidebar box and `/`; `GET /api/v1/search`, literal, case-insensitive, limited by role |
| U2 | Resizable event and evidence panels | High | Partly: Streamlit cannot drag-resize; Settings offers stacked or side by side (40/50/60%) and 8/15/30 rows; side by side stacks below 1,200 px |
| U3 | Filters and selection kept during live updates | High | Done: filters kept per page for the session; selection kept by id |
| U4 | Pause and resume | High | Done: Live updates switch and `p`; pause bar on list pages; one sign-in only (a stored pause would leave tomorrow's console frozen) |
| U5 | Configurable columns and sorting | High | Done: Columns menu; times and severities sort by real order |
| U6 | Saved filters | Medium | Done: Saved views, kept with the account, up to 20, checked by the API |
| U7 | Global time range | High | Done: sidebar; alerts and incidents by latest activity, events by time; default kept with the account |
| U8 | Clickable chart segments | High | Done: opens the events the block counted (kind and received-time window) |
| U9 | Copy ids, hosts, timestamps | Medium | Done: copy blocks on alerts, incidents and events |
| U10 | Expandable evidence and a sanitised JSON view | High | Done: secret-looking keys blanked, values over 400 characters cut, database ids dropped |
| U11 | Keyboard shortcuts | Medium | Done: `g` + letter, `/`, `p`, `[`, Esc; listed in Settings |
| U12 | Breadcrumbs | Medium | Done |
| U13 | Collapsible sidebar | Medium | Done: Streamlit's own collapse, and `[` |
| U14 | Light and dark theme | Optional | Not done: the console is built and contrast-checked for dark; a second theme would double the styling three days before the deadline |
| U15 | Density | Optional | Done: comfortable or compact tables |
| U16 | First-time setup and guided demo | High | Done: Getting started page; steps tick from what LATERAL sees |
| U17 | Consistent empty, error, loading and disconnected states | High | Done: one empty card, one error callout, one disconnected callout; a 5xx is "failing", not "not running" |
| U18 | Accessible contrast and reduced motion | High | Done: every text colour at least 4.5 : 1 on its background (checked, none needed changing); reduced-motion rule |

Found while testing them, and fixed: the first click after a sidebar search was swallowed (the page switch ended the
run before the search box was recorded, so the next click replayed the search); the Columns menu showed empty after any
filter change though the table used the choice (Streamlit 1.67 shows a session-state-seeded widget in a closed popover
as empty after a rerun; reproduced in a ten-line app, values now passed directly); chart clicks searched by event time
while the chart counted by received time; the demonstration steps ticked on an alert's creation, missing alerts still
open from a rehearsal, and step 4 could tick from an older critical incident; an empty chart axis; cut-off buttons side
by side. Tests: 6 new; 325 passed, 8 skipped here; 323 passed, 10 skipped on the laptop (10 Dec).

**10 Dec 2026, evening: the redesign brief, first part.** The brief (30 sections) is larger than the three days left
allow safely, so the parts with the largest effect and least risk were done first.

| Brief section | State |
|---|---|
| 6, 7 Design system: no grid backgrounds, gradients, glows, serif type or decorative animation; graphite palette; sans-serif with monospace for technical values; blue interaction colour; severity colours | Done |
| 8 Branding | Partly: the wordmark is plain sans-serif and the mark keeps its amber path; no new logo or favicon |
| 9 Shell: monitoring status and last check | Done, in the sidebar card under the signed-in person (redrawn every second) |
| 10 Overview | Partly: wording and states fixed; layout unchanged |
| 11 Three-pane incident workspace | Not done |
| 17 Monitoring health apart from threat severity | Done (`monitor_state`; never green while monitoring is incomplete) |
| 20 Employee portal redesign | Not done |
| 21 Smaller flaws 1, 2, 18, 20, 24 | Done ("Under attack", "Calm", typography, the pulsing animation, time of the figures). Many others were already fixed on 9 Dec (selection and filters kept, pause, pagination, saved views, sanitised JSON); the rest are not checked one by one |
| 22 Ctrl+K | Not done (search is `/` and the sidebar box) |
| 23 Responsive | Dashboard checked at 1440, 1024 and 390 px |

Tests: 3 new; 328 passed, 8 skipped here; 326 passed, 10 skipped on the laptop (10 Dec, 21:11).

**10 Dec 2026, night: sign-in first and Getting started once** (asked for at 21:18). The sign-in page showed the full
menu, and Getting started was second in it for everyone. Now: a sign-in card alone while the live service runs (no
sign-up; accounts come from an administrator); Getting started opens by itself on a person's first sign-in and then sits
under Help (`onboarded` preference); the menu is grouped as in brief section 9 (Operations, Detection, Administration,
Help, Research). Tests: 2 new; 330 passed, 8 skipped here; laptop run still to do.

**10 Dec 2026, late night: close button, dashboard tour, spacing** (asked for at 21:45). Getting started has Close; the
live dashboard has a first-visit tour (13 steps, once per account, again from Getting started); every live page was
checked at 1366 px and ten spacing faults fixed (see `CHANGELOG.md`). Not changed: the tables' own look (Streamlit draws
them), and the chart's empty space when there are few events. Tests: 4 new; 334 passed, 8 skipped here.

---

## History: the operational build of 7 Dec (from OPERATIONAL_PROGRESS.md)


Started 7 Dec 2026. Deadline 15 Dec 2026. Scope agreed with Pavan: P0 first, P1 only after P0 works on his laptop.

## Audit of the existing project (7 Dec 2026)

What already exists (Academic Edition, frozen as release 1.0.0 on 7 Dec 2026, checksums in `RELEASE_SHA256.txt`):

| Requested item | State before this work |
|---|---|
| Isolation Forest per account type, rule baseline, 26 features from 4 LANL sources | Exists (`src/ifbaseline/`), 77 tests |
| Event correlation, candidate attack paths, campaigns on exact seconds, first success vs attempt | Exists (`src/ifbaseline/reconstruct/graph.py`) |
| ATT&CK suggestions, behavioural deviation, alert budget queue, historical replay, PDF report, CSV upload | Exist (`app/core.py`, `streamlit_app.py`), LANL data only |
| Research evaluation, label-free emulation, reproduction commands, lock file, cache manifests | Exist (`scripts/`, `results/`, README) |
| Login, roles, users, persistence (MongoDB), FastAPI, live events, worker, notifications | **Did not exist**: the console reads Parquet files only, analyst decisions live in the browser session |
| Employee portal, Windows collector, LAN deployment, Windows scripts | **Did not exist** |

Academic items from the list that were still open on 7 Dec: validation replay (dropped on 6 Dec instead of given a
training-day threshold) and lower-confidence marking of ambiguous links. Both done on 7 Dec (see below).

## Architecture (decisions)

- The research code is not rewritten. The live system lives in `operational/` and reuses `app/core.py` and
  `src/ifbaseline/` only where they fit; the Streamlit console gains a login and live pages.
- One FastAPI service (`operational/lateral_ops/api.py`) is the only way in: ingestion, login, every read and write.
  Permissions are checked there, server-side; the console only shows what the API returns.
- MongoDB (local, `127.0.0.1:27017`, never exposed) holds all live data; LANL research data stays in Parquet.
- The worker is a separate process, so detection runs when no console is open. Its queue is the `status` field of
  `security_events`, claimed with an atomic update and a lease, so a crash leaves nothing half-done.
- Each event source (portal, each Windows computer) has its own key; the server, not the sender, sets the provenance
  (`live-portal`, `live-windows`, `replay-lanl`, `test-fixture`).
- Portal accounts (`portal_users`) and console accounts (`users`) are separate collections.
- Passwords: argon2 (argon2-cffi). Console sessions: random tokens, only their SHA-256 stored, 8 h expiry.
- The hourly LANL Isolation Forest is not fed minute-level live data. A live model is P1 and will be marked
  "collecting baseline, not validated" unless real data justifies more.
- Tests use mongomock (an in-memory MongoDB stand-in): it does not enforce schema validators, so those are checked
  against the real MongoDB 8.2 on the laptop.

## Completed

- 7 Dec: validation-day replay with a threshold set on the training days; test days keep the validation threshold
  (`core.REPLAY_THRESHOLD_FROM`, `core.score_training_days`, `core.replay_threshold`; app, `check_live_budget.py`; test).
  Result (`results/live_budget_report.md`, five seeds): the training-day threshold is a poor guide. With a fixed
  threshold the validation days get 368 alerts a day for an aim of 100 (forest) and 1,746 (rule); 6,118 and 2,510 for
  an aim of 1,000. Training-day scores are in-sample (the forest was fitted on them, and "new destination" is defined
  against the same days), so the threshold is set too low. The daily-budget queue still raises exactly k a day.
  Test-day rows are unchanged.
- 7 Dec: campaign links carry a confidence (`graph.link_pairs`): lower when times are whole hours, when arrival and
  departure share a second, or when the computer had more than 5 users in training. Joins unchanged (step 8 and 8b
  reports byte-identical). Shown on the Attack paths page; test.

- 7 Dec, day 1: operational core in `operational/lateral_ops/`: settings (`config.py`, `.env`), MongoDB collections,
  indexes and validators (`db.py`), event schema and checks (`events.py`), Argon2 passwords, hashed session tokens,
  lockout and role permissions (`security.py`), FastAPI service with sign-in, users, sources (keys shown once),
  single and batch ingestion, event search, audit log and health (`api.py`); `scripts/init_db.py`,
  `scripts/create_admin.py`; `tests/test_ops_api.py` (11).
- 7 Dec, day 2: detection worker with MongoDB queue, 60 s lease, 3 attempts then `failed`, retention purge
  (`worker.py`); 8 rules with versions (`rules.py`); alerts with dedupe, incidents by entity within 60 min, severity
  step-up for more than one kind of warning, candidate activity sequence, per-person notifications with a minimum
  severity (`cases.py`); routes for alerts, incidents (status, assignment, notes, required decision reason, PDF),
  notifications, rules, settings and live metrics (`api_cases.py`, `report.py`); the Corvane demo intranet
  (`operational/portal/`: Flask, own accounts, CSRF, signed HttpOnly cookies, idle and absolute timeouts, lockout at
  10, CSP without scripts, device reference cookie, background sender with spool file and rejected file;
  `scripts/create_portal_users.py`, `scripts/run_portal.py` on Waitress); `tests/test_ops_detection.py` (14) and
  `tests/test_ops_portal.py` (10), including portal sign-in guessing to a critical incident end to end.
  113 tests pass (three full runs).

- 7 Dec, day 3: live pages in the existing console (`app/live.py`, `app/live_api.py`; `streamlit_app.py` gains a
  "LIVE · YOUR NETWORK" section above the research pages). Sign-in through the API (token kept in the tab's session
  only), live dashboard refreshing every 5 s (fragments), notification bell with unread count, pop-ups and an
  optional tone for high and critical, alert centre with evidence and acknowledge, live incidents (candidate
  sequence, timeline, alerts, history, status/assignment/severity with required reason, notes, PDF), notifications,
  event explorer, devices and sources (key shown once, rotate, enable/disable), detection rules (admin edits), users
  (admin), system health with settings and audit log. Research pages need no sign-in (public LANL data only); without
  the research data files only the research pages stop. Fixes found on screen: sound switch hidden by a CSS selector,
  stale incident description (now rebuilt from all its alerts), quiet intranet shown offline (heartbeat every 60 s),
  cut-off and padded tables. `tests/test_ops_console.py` (5, Streamlit AppTest against the in-process API) plus 2;
  a deliberate break of the role check made the viewer test fail. 120 tests pass (two full runs).

- 7 Dec, day 4 (first half): install lists fixed (the console needs httpx; `requirements.txt` now pulls in
  `operational/requirements.txt` and mongomock; `requirements-lock.txt` keeps every research package at its 6 Dec version
  and adds only the live packages, 129 tests pass in a fresh environment with exactly those). Windows collector
  (`operational/collector/`: mapping of 4624/4625/4688 and Sysmon 1/3/22, service and machine accounts left out,
  command-line scrubbing, checkpoint moved only after delivery or spool; `winlog.py` with pywin32;
  `scripts/run_collector.py`). The sender moved to `lateral_ops/sender.py` (shared by intranet and collector, heartbeat
  with channel states). `scripts/lateral.py` (setup, start supervisor with restart limits and ordered clean stop, stop,
  status, backup, restore with typed confirmation and a safety copy) and the batch files; `.env.example`;
  `LAN_GUIDE.md`; `.gitignore` covers logs, run, backups and .venv. Fixed after tests: `DB_PASSWORD=` passed the
  scrubber; a same-second restore overwrote the backup being read; stop skipped unknown parts; the intranet ignored
  Ctrl+Break. Package `LATERAL_live_beta_2026-12-07.zip` (187 files) passed all tests from a fresh copy and is unpacked on
  the laptop in `D:\Downloads\MCA_project_code\_live_beta_2026-12-07\` (same SHA-256).

## Pending (P0, in order)

1-4. Done (above).
5-6. Built and tested here (above); still to run on the laptop: setup.bat, start.bat, start_collector.bat, phone test.
7. Tests for every P0 part; documents; laptop end-to-end run of the nine scenarios.

## Modified files

- `streamlit_app.py` (live section, narrower missing-data stop), `app/live.py` and `app/live_api.py` (new),
  `operational/lateral_ops/cases.py` (description rebuilt), `operational/portal/emitter.py` (heartbeat),
  `tests/test_ops_console.py` (new) (day 3)
- `operational/` (new), `tests/ops_helpers.py`, `tests/test_ops_api.py`, `tests/test_ops_detection.py`,
  `tests/test_ops_portal.py` (new, days 1-2)
- `app/core.py`, `streamlit_app.py`, `scripts/check_live_budget.py`, `src/ifbaseline/reconstruct/graph.py`,
  `tests/test_regressions_dec6.py`, `tests/test_step8.py` (7 Dec, academic items)

## Failed tests / known issues

- None open. 130 tests pass (7 Dec, day 4; `reset_console_password.py` added after the first laptop run).
- Console sign-in locks by address see one address (the console's computer), so five wrong console passwords lock
  console sign-in for everyone for 15 minutes. Acceptable while the console stays on 127.0.0.1; a fix would pass the
  browser's address from the console and trust it only from 127.0.0.1.
- Fixed on day 2 after tests found them: rule settings accepted text such as "3" as a number (now strict);
  the candidate sequence order was random when two alerts started in the same second (now: earlier end first,
  then creation time); incident history used an arrow the PDF font cannot draw (now words).
- Not covered yet: mongomock does not enforce the schema validators; checked against MongoDB 8.2 on the laptop.
- The incident PDF uses the built-in Helvetica font, which draws Western European characters only. Notes typed
  in Kannada or with symbols such as arrows print as boxes in the PDF (the console shows them correctly).
- Not checked yet (laptop only): pywin32 event reading, Ctrl+Break handling by uvicorn and Streamlit on Windows,
  MongoDB bindIp on the laptop, whether a wrong Windows Hello PIN is logged as 4625.
- Upstream test warning in a fresh environment: Starlette's test client asks for `httpx2`; harmless, left visible.

- The console's sign-in lives in the browser tab's session: reloading the page signs the person out (by design;
  no token is put in a cookie or the address).
- The alert tone needs the browser to allow sound after a click; some browsers block it until the person has
  interacted with the page.
- Day 3 screenshots come from a scripted browser in the sandbox (in-memory database stand-in), not from people on a
  network; report screenshots must come from the laptop run.

## Assumptions

- Demo network: Pavan's phone hotspot or own router is recommended (college Wi-Fi often isolates devices); the guide
  covers both.
- MongoDB Server 8.2 is installed on the laptop (`C:\Program Files\MongoDB\Server\8.2`); whether its service runs is
  checked on day 4.

## Packages of 8 Dec 2026 (night)

Built with `python scripts/make_release.py` after the final test runs (311 passed, 8 skipped, on Python 3.11, 3.12
and 3.13): `LATERAL_Academic_Edition_v1.0.zip` (136 files) and `LATERAL_Operational_Edition_v1.0_beta.zip` (227 files).
Both passed the credential scan. Their SHA-256 checksums are in `RELEASE_SHA256.txt` beside the zips. Compared with
release 1.0.0: 120 files unchanged, 13 changed, 94 new, none removed (`CHANGELOG.md`).

Applied on the laptop on 8 Dec at 23:23 (hash checked, 227 files copied, `.venv`, `.env`, logs and run kept); the
real-MongoDB tests (8 passed) and the full suite (309 passed, 10 skipped) then passed there on Python 3.14.5. On 9 Dec:
`.env` already had `LATERAL_PORTAL_LOGIN_MAX_FAILS=5`; the checklist, `measure_performance.py` and the collector with
Sysmon were run (see the 9 Dec entries above).

## 13 to 15 Dec 2026: the live part made to match the whole title

- 13 Dec: behaviour model (`behaviour.py`, rule AI-BEHAVIOUR) and attack paths (`paths.py`) in the live part; model card,
  model alerts with their features, an Attack path tab and a Live attack paths page in the console; new API routes
  `/incidents/{id}/path`, `/paths`, `/paths/{id}`, `/model`, `/model/scores`. The fair test of the live part on LANL
  (`replay_test.py`) ran on the laptop in 307 minutes with 3 workers. 20 new tests.
- 15 Dec: two tests that failed were faults in the tests (a sample event dated 7 Dec, refused once older than 7 days;
  the replay test left the per-source rate limit off for later tests in the same session). `replay_test.py --grade-only`
  grades a finished run again; a full run now records its sample. One new test: 363 in all.


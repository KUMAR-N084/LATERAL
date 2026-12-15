# LATERAL architecture

LATERAL has two parts that share one console:

- **Research** (the academic project): an Isolation Forest and a rule baseline on the public LANL Cyber1 dataset, with
  the attack-path reconstruction built on top. It reads files and writes files. It never sees live data.
- **Live operational beta**: a small security monitoring system that watches a demo employee intranet and, optionally,
  one Windows computer. It detects with rules, groups alerts into incidents, and helps an analyst investigate. It
  never blocks an account or changes anything by itself.

This file describes the live part. The research pipeline is described in `README.md`.

## The pieces

```
  phone / second computer            the laptop (127.0.0.1 unless stated)
  ───────────────────────            ─────────────────────────────────────────────────────────────────────────
   browser ── HTTP :5000 ──────►  Corvane intranet (Flask + Waitress)          Windows event logs
                                     │ events, through its SQLite outbox             │ read-only
                                     ▼                                                ▼
                                  LATERAL API (FastAPI + Uvicorn) :8000  ◄──  Windows collector (pywin32)
                                     │  checks each event, stores it once          events through its SQLite outbox
                                     ▼
                                  MongoDB :27017  (security_events queue, alerts, incidents, ...)
                                     ▲
                                     │  claims one event at a time (lease), runs the rules
                                  Detection worker (own process; runs while no console is open)
                                     ▲
                                     │  reads through the API with the user's token
                                  Console (Streamlit) :8501  ── the analyst's browser on the laptop
```

Only port 5000 is ever opened to the network, and only for the phone test (`operational/LAN_GUIDE.md`). MongoDB, the
API and the console listen on 127.0.0.1.

| Part | Code | Runs as |
|---|---|---|
| API | `operational/lateral_ops/api.py`, `api_cases.py`, `api_identities.py` | `uvicorn lateral_ops.api:app` |
| Detection worker | `operational/lateral_ops/worker.py`, `rules.py`, `cases.py`, `graph.py` | `python -m lateral_ops.worker` |
| Intranet | `operational/portal/` | `scripts/run_portal.py` (Waitress) |
| Windows collector | `operational/collector/` | `start_collector.bat` (as administrator) |
| Senders' outbox | `operational/lateral_ops/sender.py`, `outbox.py` | inside the intranet and the collector |
| Console | `streamlit_app.py`, `app/live.py`, `app/live_api.py` | `streamlit run streamlit_app.py` |
| Control | `operational/scripts/lateral.py` and the `.bat` files | setup, start, stop, status, backup, restore, rotate keys |

`start.bat` starts the API, the worker, the intranet and the console, and stops all of them together.

## An event's path

1. **Source.** The intranet reports what happened (a sign-in, a refused page, a download), never whether it is
   suspicious. The collector maps Windows records (Security 4624, 4625, 4688; Sysmon 1, 3, 22) to the same format.
   The collector can be told not to read processes, connections, DNS lookups or command lines at all
   (`LATERAL_COLLECT_*` in `.env`).
2. **Outbox.** Each event is written to the source's SQLite outbox before it is sent, and removed only when LATERAL
   confirms it as stored or as a duplicate. A refused event goes to a dead-letter table with the reason.
3. **API.** The source authenticates with its own key (only a hash is stored). Each event is checked on its own:
   schema, length limits, time (not in the future, not older than 7 days), the event types its kind of source may send,
   and, for a Windows source, that it names the computer the source belongs to. The server sets the event id and the
   provenance (`live-portal`, `live-windows`, `replay-lanl`, `test-fixture`, `live-external`); a source cannot choose
   them. The answer has one line per event: accepted, duplicate or rejected with a reason.
4. **Queue.** Stored events wait with status `pending`. The worker claims one with an atomic update and a 60-second
   lease, so two workers never take the same event, and an event whose worker died is picked up again.
5. **Rules.** `rules.evaluate` runs every enabled rule on the event, counting by when events happened. An event that
   arrives after later events were already checked makes the worker check those again (requirement 15).
6. **Alert.** One alert per rule and account (or computer) while it stays active; later evidence extends it and every
   reason it was given is kept. A unique "current" key in MongoDB stops two workers from making twin alerts.
7. **Incident.** An alert of low severity or more opens an incident or joins the open one for the same account, the
   same computer, or the same person through verified links. Informational alerts only join. A decided incident is
   never changed; new activity opens a related one.
8. **Severity.** An incident's severity comes from its evidence (`cases.assess_severity`), with the reasons stored on
   it. Analysts can override it.
9. **Warning.** A notification is written for new and rising alerts, within the alert budget; the console's bell,
   pop-ups and optional sound read from there.

## Data (MongoDB collections)

| Collection | Holds | Kept |
|---|---|---|
| `security_events` | every stored event, with its queue status | 90 days (`LATERAL_RETENTION_DAYS`), except evidence |
| `evidence_archive` | events that alerts cite, moved out of the live table by the clean-up | never removed automatically |
| `alerts` | alerts with their evidence ids, reasons, severity, method (`rule`) | |
| `incidents` | incidents: alerts, links, severity and its reasons, decisions, status history | |
| `analyst_actions` | each incident's history (worker and people) | |
| `notifications`, `notification_stats` | warnings, and per-hour counts of shown, repeated, grouped, below-minimum | |
| `detection_rules`, `rule_counters` | rule settings (editable), and how many events each exclusion list left out | |
| `identities` | people, with their verified accounts and devices | links are marked removed, never deleted |
| `monitored_sources`, `source_auth_failures` | sources (key hash, host, last heartbeat, counters), refused keys per address and hour | refused keys: 7 days |
| `users`, `sessions`, `login_attempts` | console accounts, sessions, sign-in attempts | sessions expire; attempts 24 h |
| `portal_users`, `portal_sessions` | intranet accounts and their sessions (each can be ended) | session records 30 days |
| `audit_logs` | every administrative change and sign-in | |
| `system_settings`, `worker_status` | settings, counters, worker heartbeats (with CPU and memory) | |

Validators on the main collections are enforced by MongoDB itself; the indexes are created by `db.init_db`, which
`start.bat` runs on every start (nothing is dropped).

## Detection (all rule-based)

| Area | Rules |
|---|---|
| Sign-ins | AUTH-FAIL-BURST, AUTH-SUCCESS-AFTER-FAIL, AUTH-NEW-HOSTS, NEW-DEVICE, OFF-HOURS |
| Intranet use | ACCESS-DENIED, DOWNLOAD-BURST |
| Programs | PROC-DUAL-USE, PROC-NEW, PROC-NEW-PARENT |
| DNS (Sysmon 22) | DNS-BURST, DNS-MANY-DOMAINS, DNS-NEW-DOMAINS, DNS-NEW-PROCESS |
| Connections (Sysmon 3) | NET-BURST, NET-MANY-DESTS, NET-NEW-DESTS, NET-NEW-PROCESS, NET-ADMIN-PORT |

Every setting has limits, and an administrator can change them on the Detection rules page; the worker picks up a
change within 10 seconds. The rules that compare with history judge each computer or account against its own past and
give no verdict until there is enough of it. No rule claims bytes or packets: Sysmon does not record them.

Behaviour model (13 Dec 2026, `lateral_ops/behaviour.py`, rule AI-BEHAVIOUR). An Isolation Forest (200 trees) scores
every hour of each person's activity on 27 features built the same way as the research features (sign-ins, programs,
DNS lookups, connections, one flag per source; no bytes or packets, which Sysmon does not record). It is trained on the
LANL training days (0 to 7) of the research sample, person accounts only, without reading any attack label. The score
says how rare the hour is among the training hours; the alert is medium when an hour is rarer than 1 in 3,000 normal
hours and high from 1 in 10,000 (chosen on the validation days 8 to 11), names the features furthest from normal, and
joins the same incident as the rule alerts. Until an environment has 24 hours of history nothing counts as new or rare
and the model raises nothing. Learning from the monitored network is a setting, off by default.

Attack paths (`lateral_ops/paths.py`): each incident shows its sign-ins from computer to computer in time order, and two
incidents join one attack path when one account reaches a computer through a never-used sign-in pair and another leaves
it the same way within 6 hours (the research rule); computers used by more than 50 accounts never join incidents.

The live part is tested on LANL by `operational/scripts/replay_test.py` (`run_replay_test.bat`; `--grade-only` grades a
finished run again). On the replay of LANL days 6 to 15 (every red-team user and 150 other users; graded on days 12 to 15, `results/live_replay_report.md`) the rules found 33.3% of the 135 attack hours, the model 22.2% and either 43.7% (14 hours only by the model); per normal user and day the rules raised 0.855 alerts and the model 0.093.

## Correlation and reconstruction

- Alerts join an incident by account, by computer, or by person. A person is joined across the intranet and Windows
  only through links an administrator verified (an account, a registered computer or intranet browser). A shared
  address or two events close in time never join anything. Live, replayed and test data are never joined.
- The candidate sequence orders an incident's alerts by when their first events happened and says "followed by" only
  when one began after the other ended.
- The relationship graph (`graph.py`) shows which accounts, addresses, browsers, computers, programs, documents and
  destinations the evidence connects. Each edge is direct (recorded events) or inferred (a verified link), says whether
  the attempts succeeded, and has a confidence and a reason. It is labelled a candidate picture, never proof.

## Operating modes

| Mode | Where | Data |
|---|---|---|
| Research | console, "Research · LANL Cyber1" pages; `scripts/run_*.py` | the LANL files and the project's results |
| Historical replay | `operational/scripts/replay_lanl.py`, then the live pages | recorded LANL sign-ins through the live pipeline, marked "LANL replay" |
| Live operational | console, "LIVE · your network" pages | the intranet and the Windows collector |

The research page "Score replay" plays back the model's scores for recorded days; it does not use the live pipeline.

## Things that are deliberately not here

No automatic blocking or account changes, no packet capture, no cloud services, no Docker. MongoDB has
no password on the demo laptop because it listens on 127.0.0.1 only; HTTPS is documented but not set up, because the
demo runs on a private network with made-up accounts (`SECURITY.md`).

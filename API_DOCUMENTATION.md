# LATERAL API

FastAPI service on http://127.0.0.1:8000 (`LATERAL_API_HOST`, `LATERAL_API_PORT`). While `LATERAL_API_DOCS=true`, the
interactive reference is at http://127.0.0.1:8000/docs. This file is the summary; the list of routes below was
generated from the code (44 routes on 8 Dec 2026).

## Calling it

- Console users sign in with `POST /api/v1/auth/login` and send `Authorization: Bearer <token>`.
- Event sources send `X-Source-Key: <key>` (made on the Sources page, shown once).
- Every answer is `{"ok": true, "data": ..., "meta": {...}}` or `{"ok": false, "error": {"code": "...", "message": "..."}}`.
  Lists are paged with `page` and `page_size` (at most 200); `meta` has `total`.
- Common codes: 401 not signed in or wrong key, 403 role or source not allowed, 404 not found, 409 conflict (for
  example a decided incident), 413 request too large, 422 invalid input (`problems` names the fields, never the
  values), 429 rate limit or locked account, 503 database not reachable.

```
curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login -H "Content-Type: application/json" ^
     -d "{\"username\": \"analyst\", \"password\": \"...\"}"
curl -s http://127.0.0.1:8000/api/v1/alerts?order=priority -H "Authorization: Bearer <token>"
```

## Sending events

`POST /api/v1/events/batch` with `{"events": [ ... ]}`, at most 500 events and 2 MB. One event:

| Field | Required | Notes |
|---|---|---|
| `source_event_id` | yes | the source's own id, letters, digits and `. _ : -`; the same id twice is stored once |
| `event_type` | yes | intranet sources: `auth.login.success`, `auth.login.failure`, `auth.logout`, `resource.access`, `resource.denied`, `file.download`, `session.activity`. Windows sources: `windows.logon.success`, `windows.logon.failure`, `process.start`, `network.connection`, `dns.query`. Replay, test and external sources: any of these. |
| `ts` | yes | ISO time with a time zone; not more than 5 minutes ahead, not older than 7 days (replay sources excepted) |
| `outcome` | no | `success`, `failure`, `denied` or `info` |
| `account`, `host`, `src_ip`, `session_ref`, `resource`, `process`, `parent_process`, `dest` | no | text with length limits; `src_ip` must be an address; `dest` is a domain (DNS) or `ip:port` (connections) |
| `details` | no | up to 20 plain-named fields of text, numbers or true/false; names that look like secrets are blanked |

Unknown fields are refused. A Windows source's `host` must be its own computer. The answer has `accepted`,
`duplicates`, `late`, `rejected` (index, id, reason) and `results` (one per event, in order: accepted, duplicate or
rejected). Senders must treat only accepted and duplicate as delivered.

## Routes

| Route | Who may call it | What it does |
|---|---|---|
| `GET /api/v1/alerts` | admin, analyst, viewer | Alerts, newest first; filters `status`, `min_severity`, `entity`, `provenance`; `order=priority` puts the most severe first. |
| `GET /api/v1/alerts/{alert_id}` | admin, analyst, viewer | One alert with its evidence events and every reason it was given. |
| `POST /api/v1/alerts/{alert_id}/ack` | admin, analyst | Acknowledge an alert (someone is looking at it). |
| `GET /api/v1/audit` | admin | The audit log, newest first. |
| `POST /api/v1/auth/login` | anyone | Sign in with `username` and `password`; returns a session token. |
| `POST /api/v1/auth/logout` | any signed-in user | End this session. |
| `GET /api/v1/auth/me` | any signed-in user | Who is signed in, their role and permissions. |
| `GET /api/v1/events` | admin, analyst | Stored events; filters `account`, `host`, `event_type`, `provenance`, `source_id`, `session_ref`, `since_minutes`. |
| `POST /api/v1/events` | an event source (X-Source-Key) | One event from a source. |
| `POST /api/v1/events/batch` | an event source (X-Source-Key) | Up to 500 events from a source; one result per event. |
| `GET /api/v1/health` | anyone | Public: is the API up and can it reach the database. No counts or names. |
| `GET /api/v1/health/details` | admin, analyst, viewer | Database, workers (with CPU and memory), the API's own CPU and memory, queue, quiet sources. |
| `GET /api/v1/identities` | admin, analyst | People with their verified accounts and devices. |
| `POST /api/v1/identities` | admin | Add a person (`name`, `notes`). |
| `POST /api/v1/identities/{identity_id}/accounts` | admin | Link an account (`source`: live-portal or live-windows, `account`, `evidence`). |
| `POST /api/v1/identities/{identity_id}/devices` | admin | Register a device (`kind`: computer or browser, `value`, `label`, `evidence`). |
| `POST /api/v1/identities/{identity_id}/unlink` | admin | Mark one link removed (kept, so earlier incidents still show what they were joined on). kind: account, computer |
| `GET /api/v1/incidents` | admin, analyst, viewer | Incidents; `open_only`, filters. |
| `GET /api/v1/incidents/{incident_id}` | admin, analyst, viewer | One incident with alerts, timeline, sequence, history and relationship graph. |
| `PATCH /api/v1/incidents/{incident_id}` | admin, analyst | Change status, assignment, severity, or record a decision (a reason is required for decisions). |
| `GET /api/v1/incidents/{incident_id}/graph` | admin, analyst, viewer | The incident's relationship graph: nodes, edges (direct or inferred, outcome, confidence, why) and notes. |
| `POST /api/v1/incidents/{incident_id}/notes` | admin, analyst | Add a note. |
| `POST /api/v1/incidents/{incident_id}/reopen` | admin | Bring a decided incident back under investigation: administrators only, with a reason. The earlier decision stays in |
| `GET /api/v1/incidents/{incident_id}/report.pdf` | admin, analyst, viewer | The incident report as PDF (recorded in the audit log). |
| `GET /api/v1/me/preferences` | admin, analyst, viewer | Your own preferences. |
| `PATCH /api/v1/me/preferences` | admin, analyst, viewer | Change your own preferences (sound, pop-ups, refresh, display, saved views, `onboarded`: Getting started has been shown, and `toured`: the dashboard tour has been shown). |
| `GET /api/v1/metrics` | admin, analyst, viewer | Dashboard figures: events, alerts, incidents, delays, sources (with quiet flags), refused counts, worker resources. |
| `GET /api/v1/notifications` | admin, analyst, viewer | Your notifications, with the unread count. |
| `POST /api/v1/notifications/read_all` | admin, analyst, viewer | Mark all your notifications read. |
| `POST /api/v1/notifications/{notification_id}/read` | admin, analyst, viewer | Mark one read. |
| `GET /api/v1/rules` | admin, analyst | Each rule with what its settings may be: limits (number range, or how many list entries) and help. |
| `PATCH /api/v1/rules/{rule_id}` | admin | Change a rule's `enabled`, `severity` or `params` (checked against its limits; a refused change saves nothing). |
| `GET /api/v1/settings` | admin, analyst, viewer | System settings. |
| `PATCH /api/v1/settings` | admin | Change `notify_min_severity`, `notify_routine_per_hour`, `important_accounts`, `important_hosts`. |
| `GET /api/v1/sources` | admin, analyst | Event sources with their state and counters. |
| `POST /api/v1/sources` | admin | Add a source (`source_id`, `kind`, `name`, optional `host`); the key is in the answer, once. |
| `POST /api/v1/sources/heartbeat` | an event source (X-Source-Key) | A source says it is up, with its delivery figures and collection report. |
| `PATCH /api/v1/sources/{source_id}` | admin | Enable or disable a source. |
| `POST /api/v1/sources/{source_id}/rotate` | admin | A new key for a source; the old one stops working. |
| `GET /api/v1/stats/alerting` | admin, analyst, viewer | What happened to warnings in the last `hours` (requirement 16): shown, repeated, grouped by the budget, below the |
| `GET /api/v1/stats/workload` | admin, analyst, viewer | The analysts' workload: open incidents by person and status, alerts waiting, how fast alerts are acknowledged, |
| `GET /api/v1/users` | admin | Console users. |
| `POST /api/v1/users` | admin | Add a console user. |
| `PATCH /api/v1/users/{username}` | admin | Change role, disable, reset password or name; ends that user's sessions. |

`GET /api/v1/stats/alerting?hours=24` returns `totals` (`shown_urgent`, `shown_routine`, `repeated`, `grouped_budget`,
`below_minimum`), `per_hour`, `alerts_created`, `routine_budget_per_hour` and `routine_used_last_hour`.

`GET /api/v1/incidents/{id}/graph` returns `nodes` (`id`, `kind`, `label`, `events`, `first_seen`, `last_seen`),
`edges` (`from`, `to`, `relation`, `outcome`, `basis` direct or inferred, `confidence`, `count`, `event_ids`, `why`),
`notes`, `kinds` and `counts`.

# Security of LATERAL (operational beta)

LATERAL is an MCA research prototype for a controlled demonstration on a network you own, with made-up accounts. It
has not had an independent security test and is not ready to be exposed to the internet or to real employees' data.
This file says what it protects, how, and what it does not do.

## Where it listens

| Port | What | Default address | Open to the network? |
|---|---|---|---|
| 27017 | MongoDB | 127.0.0.1 | Never. Setup checks MongoDB answers on this computer only. |
| 8000 | LATERAL API | 127.0.0.1 | Only if a collector on another computer must send events (`LATERAL_API_HOST=0.0.0.0`, firewall rule for private networks). |
| 8501 | Console | 127.0.0.1 | No. |
| 5000 | Corvane intranet | 127.0.0.1 | Only for the phone test: `LATERAL_PORTAL_HOST=0.0.0.0` and a firewall rule for private networks (`operational/LAN_GUIDE.md`). |

LATERAL never changes the firewall, audit policy or any other Windows setting itself; where one is needed, the guide
gives the command for you to run.

## Accounts and sessions

- Passwords are hashed with Argon2 (console and intranet). They are never logged, never stored in a file, and never
  echoed in an error.
- Console sessions are random tokens stored as hashes, expire after 8 hours, end at sign-out, and end at once when an
  administrator disables the account, changes its role or resets its password.
- Five wrong console passwords lock that account for 15 minutes; 20 wrong passwords from one address, for any accounts,
  make that address wait. The two limits are separate, so one person's mistakes on a shared phone or office router do
  not lock everybody else. The intranet works the same way (5 per account, 30 per address).
- Intranet sessions are signed cookies (HttpOnly, SameSite=Lax, Secure when served over HTTPS) backed by a session
  record in MongoDB. A session ends after 15 idle minutes or 8 hours, at sign-out, from "Sign out everywhere else", or
  when an intranet administrator signs that person out. A copied cookie of an ended session does not work. A disabled
  intranet account is refused on its next request.
- Every intranet form carries a CSRF token; the pages run no scripts (Content-Security-Policy), cannot be framed, and
  are never cached.
- The first console administrator is created by `create_admin.py`, which refuses when an active administrator exists.
  There is no API route that creates an administrator without one already signed in, and the last active
  administrator cannot be removed or demoted.

## Roles on the server

Every API route checks the caller's role on the server (`security.PERMISSIONS`); the console only hides what a role
cannot use. A test walks every one of the 44 routes and checks that anonymous callers get 401 and each role gets 403
exactly where its permissions say so (`tests/test_ops_security_p2.py`).

## Event sources

- Each source has its own key; only its SHA-256 hash is stored. Keys can be replaced (the old one stops at once) and
  sources disabled (their key is then refused).
- Refused keys (missing, unknown, disabled) are counted per address and hour and appear in the audit log at most once
  per address every 10 minutes, with the first 12 characters of the key's hash, never the key.
- A source cannot choose its provenance or event ids; the server sets them from the key.
- Each kind of source may send only its own event types (the intranet cannot send Windows events, and the reverse).
- A Windows source sends events about its own computer only: the one it was registered with, or, if none was given,
  the first one it reports (the pin is audited and shown on the Sources page). Events or heartbeats naming another
  computer are refused. This does not stop someone who has the key and runs on that same computer.

## The API

- Request bodies over 2 MB (`LATERAL_MAX_BODY_BYTES`) are refused with 413 before they are read; a body sent without a
  length is cut off as soon as it passes the limit.
- One address may make 1,200 console requests a minute (`LATERAL_API_PER_IP_PER_MINUTE`); each source may send 6,000
  events a minute.
- Every input is validated with strict schemas and length limits; unknown fields are refused. Filters are plain strings
  compared for equality, detail field names must be plain words, and settings lists accept names only, so no request
  can put a MongoDB operator into a query.
- Error answers name the field and the problem, never the value sent. Unexpected errors answer with a short message;
  the details go to the API log, which records the path only (no query strings, headers, tokens or keys).
- `/docs` and `/openapi.json` can be switched off (`LATERAL_API_DOCS=false`) when other devices can reach the API.

## Data and privacy

- Detail fields whose names look like secrets (password, token, cookie, key...) are blanked on arrival. Command lines
  are scrubbed of anything that looks like a password or token before they leave the computer; the scrubbing is best
  effort.
- The collector can be told not to collect processes, connections, DNS lookups or command lines at all
  (`LATERAL_COLLECT_*`); a kind switched off never leaves the computer.
- The intranet sends LATERAL a hash of its browser cookie, never the cookie, and a random session reference, never
  the session itself.
- Events are kept 90 days; evidence of open incidents is never removed and other evidence is archived, not deleted.
- Administrative changes, sign-ins, report downloads, rule and setting changes, identity links and source changes are
  in the audit log.
- MongoDB has no password on the demo laptop. It listens on 127.0.0.1 only, so other computers cannot reach it, but any
  program running on the laptop could read or change LATERAL's data, the audit log included. For anything beyond the
  single-laptop demo, create a MongoDB user, set `security.authorization: enabled` in `mongod.cfg`, restart the MongoDB
  service and give LATERAL the user name and password in `LATERAL_MONGO_URI` in `.env` (the MongoDB address with
  the user and password before `@127.0.0.1:27017`, and `?authSource=admin` at the end).
- Any zip made of the working folder (not with `scripts/make_release.py`) contains `.env`. `D:\Downloads\lateral_v1.zip`
  of 7 Dec is one: keep it private, and run `rotate_keys.bat` if it was ever shared.
- Backups contain password hashes and key hashes; keep them private. `.env` holds keys; it is never packed into a
  release (`scripts/make_release.py` scans every packed file and stops on anything that looks like a key).
- Raw `.evtx` files are never collected or packed. Only collect from your own computer, or with written permission.

## Detection is advice, not action

LATERAL never blocks, disables or changes an account, a session or a computer by itself. Alerts say "unusual" or
"suspicious"; only an analyst marks an incident confirmed. The relationship graph and candidate sequence are leads for
investigation, never proof of an attack or of movement between computers.

## HTTPS

The demo uses plain HTTP on a private network with made-up accounts, so intranet passwords cross the Wi-Fi
unencrypted. Before any use with real accounts or on a network you do not control, put a TLS reverse proxy in front of
the intranet (and the API if it is opened), set `LATERAL_PORTAL_COOKIE_SECURE=true`, and keep certificate checks on in
every sender. LATERAL never turns certificate verification off.

## Known gaps

- No independent security test, and no test on a hostile network.
- MongoDB has no password on the demo laptop (it listens on 127.0.0.1 only). On a shared computer, enable MongoDB
  authentication and put the user and password in `LATERAL_MONGO_URI`.
- The per-address limits are in memory: they reset when the API restarts and are not shared between two API processes.
- Command-line scrubbing is pattern-based and can miss secrets written in unusual ways.

## Reporting a problem

This is a student project; report problems to the author (Pavan Kumar N, MCA, AMC Engineering College).

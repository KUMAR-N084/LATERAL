# Live demo guide and end-to-end checklist

A script for showing LATERAL working end to end, and the record of the end-to-end checks (requirement 35). Every step
uses your own laptop, your own phone or second computer, and the made-up Corvane accounts. Do not use real people's
accounts, and do not monitor a network or a computer you are not allowed to.

**Status on 9 Dec 2026:** every scenario below is covered by an automated test that runs the real code in one process
(the intranet, the API, the worker and the console, with an in-memory database). Steps 1 to 8, 12 and 13 were run on the
laptop on 9 Dec (intranet in the Claude desktop app's browser instead of a phone; the phone was tested on 7 Dec). Steps 9 and
10 were run on 9 Dec too; step 14 is optional; step 11 cannot be done as written (below).

## Before you start (10 minutes)

1. MongoDB service running. `operational\start.bat` (keep its window open). `operational\status.bat` shows every part up.
2. Console: http://127.0.0.1:8501, signed in as the administrator. The dashboard says **LIVE**.
3. For the phone: follow `operational\LAN_GUIDE.md` (private network, `LATERAL_PORTAL_HOST=0.0.0.0`, firewall rule for
   port 5000, restart). Open the address `start.bat` printed on the phone.
4. Optional: `start_collector.bat` as administrator for Windows activity.
5. In Settings, switch the alert sound on and press "Play the alert sound now" once (browsers need one click first).
6. Have a second console account ready (an analyst) and a viewer, made on the Users page.

## The demo (about 15 minutes)

| # | Do | You should see | Covered by | Seen on the laptop |
|---|---|---|---|---|
| 1 | On the phone, sign in as an employee (for example `asha`), open two documents of her department, download one, sign out. | The events in the dashboard's Live stream within seconds; no alert. | `test_ops_portal.py::test_a_normal_visit_is_reported_event_by_event`, `test_ops_detection.py::test_normal_activity_raises_nothing` || 9 Dec: yes. Before 08:00 it also raised OFF-HOURS (low) and, in a new browser, NEW-DEVICE (informational); see the note below the table. |
| 2 | Sign in as `vikram` with a wrong password 5 times. | The intranet says the account is locked and for how long; another account still signs in from the same phone. On the console: a warning pop-up, the bell count goes up, the sound plays; an alert "Repeated failed sign-ins" (medium) with the count in its reason. | `test_ops_portal.py` lock tests, `test_ops_api.py`, `test_ops_console.py::test_every_alert_sound_is_a_new_sound` || 9 Dec: lock and other account yes; alert AUTH-FAIL-BURST medium (6 failures counted). Lock message on the 5th try added the same day. Sound and pop-up not seen (console was not open). |
| 3 | As `asha`, open a document of another department (for example Salary bands). | A "You don't have access to this." page; an ACCESS-DENIED alert with the document's name. | `test_ops_detection.py::test_denied_requests_escalate_and_downloads_burst` || 9 Dec: yes (ACCESS-DENIED, low). |
| 4 | As `asha`, fail her password 3 times, then sign in correctly; download 8 documents quickly. | One incident for asha: failed sign-ins, success after failures (high), many downloads. Why this severity says two independent kinds of evidence plus consequences, so it is critical. | `test_ops_severity_budget.py::test_guessing_then_restricted_downloads_is_critical_with_every_reason` || 9 Dec: yes, INC-0010 critical, with the factors listed. |
| 5 | Open the incident. Show Candidate sequence, Relationships (point at the red failed sign-in line, then the teal one), Why together, Timeline. | The graph separates failed and successful sign-ins; every line says why it is there; the note says it is a candidate picture, not proof. | `test_ops_graph.py` || 9 Dec: yes (failed and successful sign-ins drawn apart; the candidate note shown). |
| 6 | As the analyst: acknowledge the alerts, assign the incident to yourself, add a note, set it to confirmed with a reason, prepare the PDF. | The decision and status history in the History tab; the PDF has every section. | `test_ops_incident_lifecycle.py`, `test_ops_graph.py::test_the_pdf_has_the_relationships_and_why_this_severity` || 9 Dec: yes, done through the API as demo.analyst; history and a 10 KB PDF. |
| 7 | Sign in as the viewer. | Can look at the dashboard, alerts, incidents and reports; no buttons to change anything; Users and Rules pages refused. | `test_ops_console.py::test_a_viewer_can_look_but_not_change`, `test_ops_security_p2.py` (every route, every role) || 9 Dec: yes, checked through the API: reads 200, every change 403. |
| 8 | Close the console's browser tab, fail a password 5 times on the phone, then open the console again. | The alert was raised while the console was closed (the worker runs on its own). | `test_ops_detection.py` (the worker needs no console) || 9 Dec: yes (the alerts of steps 2 to 4 were raised with the console on its sign-in page). |
| 9 | With the collector running: lock the laptop, type a wrong password 5 times (your own account; stop well below 10), then the right one. | A Windows alert for your account on the laptop. With Sysmon: program starts, connections and DNS lookups in the Event explorer. | `test_ops_collector.py`, `test_ops_network.py`, `test_ops_dns.py` (stand-in logs) || 9 Dec: yes. AUTH-SUCCESS-AFTER-FAIL (high) for the Windows account after 3 wrong passwords; with Sysmon also NET-BURST, PROC-NEW, PROC-NEW-PARENT and DNS lookups in the Event explorer. Sysmon sent about 18,000 events in 10 minutes. |
| 10 | On People and devices, add a person, link the intranet account and the Windows account, then repeat steps 2 and 9. | One incident for the person with both sources, high-confidence links in Why together. | `test_ops_identity.py` || 9 Dec, intranet half: person ID-0001 linked to the Windows account and to `vikram` (a made-up stand-in); vikram's 5 wrong passwords opened INC-0024 under the person, link high-confidence with its evidence. Windows half at 08:42 (4 wrong passwords through `runas`, then the right one): its high alert joined INC-0024, which then showed both sources under the person (high, because both are authentication evidence). |
| 11 | Stop LATERAL (`stop.bat`) while the phone keeps using the intranet for a minute, then start it again. | The intranet keeps working; its outbox holds the events and sends them after the restart; nothing is stored twice. | `test_ops_sender.py` || Not run: stop.bat also stops the intranet; see the note below the table. |
| 12 | After the restart, open the incident from step 4. | Everything is still there: alerts, evidence, decisions. | `tests/integration` (passed on the laptop, 8 Dec) || 9 Dec: yes, after two restarts. |
| 13 | Open Research · LANL Cyber1 pages (Overview, Alert queue, Attack paths). | The research results as before. | the research tests (`test_step*.py` and others) || 9 Dec: yes (Overview). |
| 14 | Optional: a historical replay (`replay_lanl.py`, see the User guide). | Alerts and incidents marked "LANL replay", apart from live ones. | `test_ops_replay.py` | |

**Notes from the run of 9 Dec.**
- Step 1 raises no alert only within working hours (08:00 to 20:00, a setting) and from a browser the account used before.
- Step 2: up to 8 Dec the fifth wrong password locked the account but the page still said only "wrong"; the lock message
  came at the sixth try. Since 9 Dec the fifth wrong password says the account is now locked.
- Step 11 as written cannot be done: `stop.bat` stops the intranet with the rest. To see the outbox at work, stop LATERAL,
  then start only the intranet (`.venv\Scripts\python operational\scripts\lateral.py start intranet` from the project
  folder), use it for a minute, stop it with Ctrl+C in that window, then run `start.bat`: the intranet's waiting events
  are sent once the API is back. The automated tests in `tests/test_ops_sender.py` cover the same behaviour.

## What to say about it

- Detection is rule-based; there is no live AI model. The research part uses an Isolation Forest on the LANL data.
- Alerts mean "unusual" or "suspicious"; only an analyst confirms. LATERAL never blocks anyone.
- The graph and the sequence are leads for investigation, not proof that anyone moved between computers.
- The intranet runs over plain HTTP on a private network with made-up accounts (see `SECURITY.md`).

## After the demo

Close the firewall rule (`netsh advfirewall firewall delete rule name="Corvane intranet (LATERAL demo)"`), set
`LATERAL_PORTAL_HOST=127.0.0.1` again, and stop LATERAL.

## Recording the checks

Copy the table above into the test report with the date, the laptop, the Python version and what you saw. Screenshots
are useful; crop out anything personal (your computer's name, other windows, real notifications).

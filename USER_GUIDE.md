# Using LATERAL

The console (http://127.0.0.1:8501) opens on a sign-in card and nothing else: no menu and no page behind it until you
sign in. There is no sign-up; an administrator creates accounts (the first with `scripts\create_admin.py`). After signing
in you land on the page whose address you opened. If the live service is not running nobody can sign in, so the LANL
research pages stay open in that case.

The menu is grouped: **Operations** (Live dashboard, Alert centre, Live incidents, Event explorer, Notifications,
Search), **Detection** (Detection rules, Devices and sources, People and devices), **Administration** (Users, System
health, Settings), **Help** (Getting started) and, at the bottom, **Research · LANL Cyber1**. This guide covers the live
pages; what you see depends on your role. Signing out returns to the sign-in card.

## Roles

| Role | Can |
|---|---|
| Administrator | everything below, plus users, sources and their keys, detection rules, system settings, people and devices, reopening decided incidents, the audit log |
| Analyst | read alerts, incidents, events, sources and rules; acknowledge alerts; add notes; change an incident's status, assignment and severity; record decisions; download reports |
| Viewer | read the dashboard, alerts, incidents and reports; change nothing except their own preferences |
| Employee | the Corvane intranet only, and only the documents their department may open; never the console |

The API checks every role on the server, whatever the console shows.

## Getting started

The first time a person signs in, LATERAL opens this page by itself; **Close** (top right) goes to the dashboard, and
after that the page waits in the menu under **Help**. Having seen it is kept with the account, so it does not come back
after signing out. **Take the dashboard tour** starts the tour again. This page checks that LATERAL is ready for a demonstration (the live service answers, the detection worker runs, the
Corvane intranet and the Windows collector are connected, sound is on and, for administrators, an analyst and a viewer
account exist), with how to fix each, and lists the ten demonstration steps. Press **Start a demonstration now**: each step ticks by
itself when LATERAL sees it happen, for example vikram's wrong passwords raising their alert. Steps that only a person
can judge have a **Done** button.

## Finding things

- **Search** (the box at the top of the sidebar, or press `/`): an account, a computer, an incident or alert number, or a
  source. It looks only where your role may read. A result opens the matching page with its filter set.
- **Time range** (under the search box): how far back the alert centre, incidents and the event explorer look. Settings
  holds your default.
- **Live updates**: switch it off (or press `p`) to stop every page from redrawing while you read; a bar at the top of
  the list pages reminds you. It switches itself back on at your next sign-in.
- **Filters stay put.** Each list page keeps its filters and the row you selected while you visit other pages and while
  new alerts arrive.
- **Columns** (above each list): choose the columns and sort by any of them.
- **Saved views** (beside Columns): give the current filters a name to open them again later, from any browser.
- **Copy** and **JSON**: every alert, incident and event shows its identifiers ready to copy and its whole record as
  JSON, with anything that looks like a password or key blanked.

### Keyboard

| Keys | Does |
|---|---|
| `/` | jump to search |
| `g` then `d`, `a`, `i`, `e`, `n`, `s`, `r`, `t` or `h` | Live dashboard, Alert centre, Live incidents, Event explorer, Notifications, Search, Getting started (`r` for ready), Settings, System health |
| `p` | pause or resume live updates |
| `[` | hide or show the sidebar |
| Esc | leave a text box |

Keys are ignored while you type in a box.

## Dashboard tour

The first time a person opens the live dashboard, a short tour starts by itself: one part at a time is outlined, the
rest of the page is dimmed, and a card says what that part is for (open alerts, the main figures, each part of LATERAL,
monitoring status, the most serious incident, opening it, at risk now, the activity chart, the live stream, the bell,
search, live updates and the menu). **Next** and **Back** move through it, **Skip tour** or **Esc** ends it, and the
arrow keys work too. Parts that are not on screen (the sidebar on a phone) are left out. It runs once per account; take
it again from Getting started.

## Live dashboard

- **Open alerts** says how much work is waiting, from the alerts nobody has acknowledged: Needs attention (high or
  critical), Review (low or medium), No open alerts. Alerts are leads, not confirmed attacks. If the worker has stopped or
  no source is connected, an empty list shows as Monitoring incomplete (grey), never as all clear.
- **Monitoring status**, under your name in the sidebar, is separate from the alerts: Monitoring operational, degraded
  (a source offline or silent), Detection stopped, No sources connected or No sources set up, with the time it was last
  checked. Hover over it to see which part is affected.
- **LIVE / STALE.** LIVE means the detection worker reported in the last 30 seconds and a source is connected. If not,
  a STALE banner says why (the worker stopped, no source connected, a Windows source silent for 30 minutes), and the
  figures under it are what LATERAL had then.
- The numbers: events in the last hour, open alerts, open incidents, warnings in the last 24 hours, and the median time
  from an event reaching LATERAL to its alert.
- **Most serious open incident** shows its candidate sequence. "Then" means one step began after the other ended;
  otherwise they overlap.
- **At risk now**, **Activity** (events per minute by kind) and **Live stream** (the newest events). Click a coloured
  block in Activity to open exactly the events it counted in the event explorer.
- Every alert is rule-based. The line at the bottom says so; there is no live AI model.

## Warnings

The bell in the sidebar shows unread notifications. New alerts at or above the notification level also appear as
pop-ups, and, if you switched it on in Settings, a short sound (browsers play sound only after you clicked on the page
once). High and critical warnings are always shown. Low and medium ones are limited to 20 an hour by default; past
that they are grouped into one "N more routine warnings" notification. Nothing is dropped: every alert is in the alert
centre. The Notifications page has an **Open incident** button on each warning that belongs to one.

## Alert centre

Every alert, newest first, with filters. Select a row for its detail: why it fired (the reason has the numbers),
which rule and version, the suggested check, and the events behind it. An alert that was raised again while it was
active shows every occurrence under **Grouped**. **Acknowledge** says someone is looking at it; it does not close the
incident.

An alert is a reason to look, not proof. Informational alerts never open an incident by themselves.

## Incidents

Open incidents first. An incident gathers the alerts of one account, one computer, or one person (through verified
links). Its tabs:

| Tab | Shows |
|---|---|
| Candidate sequence | the alerts in the order their first events happened |
| Relationships | an interactive graph of the accounts, addresses, browsers, computers, programs, documents and destinations involved. Point at a box to highlight its links, point at a line to read why it is there. Solid lines come from recorded events, dashed lines from verified links; teal succeeded, red failed or was refused. The table under it has the same relationships in words. |
| Why together | each alert's link to the incident (same account, same computer, verified account, registered device), its confidence and evidence; then **Why this severity** |
| Timeline | every evidence event, oldest first; events moved to the evidence archive are marked |
| Alerts | the incident's alerts |
| History | everything the worker and people did, and the status history |

**Why this severity.** An incident starts at its strongest alert. It goes up one level only when at least two
independent kinds of evidence agree (alerts that rest on the same events count once) and something makes it matter
more: a consequence (a sign-in that succeeded after guessing, documents downloaded), an important account, computer or
document, or a verified link between sources. Several rules firing is never a reason on its own. If you set the
severity yourself, it stays until new evidence pushes LATERAL's own assessment above what it was when you set it; the
History tab says when that happens.

Analysts can assign, add notes, change the status and record decisions (confirmed, dismissed, inconclusive, resolved,
closed), each with a reason. A decided incident is not changed by new activity: a new, related incident opens instead.
Only an administrator can reopen a decided incident, with a reason; the earlier decision stays in the history.

**Prepare PDF report** builds a report with the summary, why this severity, the sequence, relationships, why the
alerts are together, alerts, timeline and history. Each download is recorded in the audit log.

## Event explorer

Every stored event, filtered by account, computer, event type, origin and time. Passwords and tokens never reach it:
the API blanks any detail field that looks like one, and the collector scrubs command lines.

## Devices and sources (administrators change; analysts read)

Each source's kind, computer, online state, last heartbeat; how many events were stored, refused and are still
waiting at the source; its last read and delivery; what it last said (including what the collector was told not to
collect); and any collection gaps. A Windows source sends events about its own computer only: the one it was
registered for, or the first one it reported ("pinned"). Administrators add sources (the key is shown once), disable
them (their key is then refused), and issue new keys (the old one stops working at once).

## Detection rules (administrators change; analysts read)

Each rule with its settings. Every setting has limits and a help line; a change that breaks a limit saves nothing. The
process rules have an **exclude** list (a program name, or parent>program such as `svchost.exe>wmic.exe`) for
recurring jobs you trust. Events a rule left out are still stored, and the **Left out** column counts them.

## People and devices

Who owns which accounts and devices, each link with how it was verified. Administrators add people, link an intranet or
Windows account, register a computer or intranet browser (the browser reference is on the intranet's My account page),
and remove a link with a reason. This is the only way the intranet and Windows activity of one person come together.

## Settings

Your own: sound, which severities make a sound, pop-ups, how often live pages refresh, and how the console looks: the
list above its details or side by side (side by side needs a wide screen and stacks on a laptop), how many rows panels
show, comfortable or compact tables, and your default time range. Administrators: the lowest
severity that notifies anyone, the routine warnings allowed per hour, and the important accounts and computers that
the severity uses.

## System health

Whether the database and detection workers are up; events waiting, being checked and set aside; delays (event to
checked, to alert, to warning); refused events and refused source keys; CPU and memory of the API, the worker and the
computer; the warnings of the last 24 hours (shown, grouped by the budget, repeats, below the level) against the
alerts raised; the analysts' workload; and the audit log for administrators.

## The Corvane intranet (employees)

A made-up company's intranet: home page with notices, documents by department (some refused to some people),
downloads, My account, and a People page for intranet administrators. My account lists the browsers you are signed in
on, with **Sign out everywhere else**. Intranet administrators can sign a person out on every device from the People
page. Sessions end after 15 idle minutes or 8 hours. Five wrong passwords lock that account (not the others) for 15
minutes. The intranet only reports what happened to LATERAL; it never decides what is suspicious.

## Historical replay

    .venv\Scripts\python operational\scripts\replay_lanl.py --dry-run --from-hour 200 --hours 6
    .venv\Scripts\python operational\scripts\replay_lanl.py --key <replay source key> --from-hour 200 --hours 6

Sends recorded LANL sign-ins through the live pipeline under a replay source (create it on the Sources page, kind
"replay"). Everything it produces is marked "LANL replay" and is never joined to live people. Background sign-ins are
one event per account, source and destination computer per hour (the grain of the project's exported data). Red-team
sign-ins carry LANL's label in their details; the rules never read it.

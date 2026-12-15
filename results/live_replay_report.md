# Live part on LANL: replay through the live pipeline

Run 13 Dec 2026 16:42 UTC, 772,842 events, 307.0 minutes (3 workers). Database lateral_replaytest (separate from the live data). Graded again 15 Dec 2026 02:56 UTC, without storing or checking anything again.

## What was replayed

- 98 users from LANL's red-team file and 150 other person accounts drawn at random (seed 2026), days 6 to 15: days 6 to 11 give history, days 12 to 15 are graded.
- Sign-ins, program starts, DNS lookups and connections from the project's hourly tables; times inside an hour are fixed offsets; connections combined per computer and hour to at most 50 destinations.
- All live rules except OFF-HOURS (LANL times carry no real clock, so working hours mean nothing there), the behaviour model and the attack paths, exactly as in the live part. No rule or model reads the labels.

## Results (test days)

| | Rules | Behaviour model | Either |
|---|---|---|---|
| Attack hours covered (of 135) | 45 (33.3%) | 30 (22.2%) | 59 (43.7%) |
| Attacked users covered (of 64) | 29 | 16 | 34 (53.1%) |
| Alerts | 1,347 | 206 | |
| Alerts that cover an attack hour | 51 (3.8%) | 22 (10.7%) | |
| Alerts on normal users, per user per day | 0.855 | 0.093 | |

The model added 14 attack hours that no rule covered.

Incidents: 920 in all, 30 holding attack hours, 95 about normal users only (0.158 per normal user per day).

## Attack paths

- Red-team sign-ins in the test days: 268; shown as steps of the attack paths of the incidents that hold them: 159 (59.3%).
- Steps in those paths: 2,099, of which 144 are red-team sign-ins (6.9%): a path is a candidate for an analyst, not a confirmed attack.
- Joined paths: 14; with two or more incidents holding attack hours: 3.

## How to read this

- Every red-team user is in the sample (as in the research's main experiment), so attacked users are far more common here than on the real network. Detection is per attacked hour or user; false alarms are per normal user and day.
- The hourly tables keep counts, not single events: repeated sign-ins of one pair in an hour are one event with a count (failures are sent one by one, up to 20), so rules that count events see fewer repeats than the raw log had.
- Only red-team sign-ins are labelled; other suspicious activity in LANL counts as a false alarm here.

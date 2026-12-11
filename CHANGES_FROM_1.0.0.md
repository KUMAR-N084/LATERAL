# LATERAL v1: what changed since release 1.0.0

Release 1.0.0 (frozen on 7 Dec 2026, morning) is the research project on the public LANL Cyber1 dataset only. It stays
exactly as it was, in `D:\Downloads\MCA_project_code` (the code in `isolation-forest-baseline`, the frozen release in
`_release_1.0.0_2026-12-07`).

LATERAL v1 is that same project plus a live part that watches real activity on your own network (the operational beta),
built on 7 Dec 2026 after my guide's comments. It lives in its own folder, `D:\Downloads\lateral_v1` (this folder). The
two packages it was installed from are in `_packages`.

Compared file by file (SHA-256) with the release 1.0.0 demo zip:

| | Files |
|---|---|
| Same as 1.0.0 | 121 |
| Changed | 12 |
| New | 56 |
| Removed | 0 |

The report, the IEEE paper and the diary are not part of either code folder. The report and paper have not been changed
for v1 yet.

## Changed (12)

Research code (the research pages still use only the public dataset):

| File | What changed |
|---|---|
| `app/core.py` | The validation days can be replayed again, with a threshold set on the training days. Campaign links carry a confidence. |
| `src/ifbaseline/reconstruct/graph.py` | `link_pairs`: each campaign link marked as higher or lower confidence (whole-hour times, same second, shared computer). Which campaigns are joined did not change. |
| `scripts/check_live_budget.py` | Replays validation days (training-day threshold) as well as test days. |
| `results/live_budget.csv`, `results/live_budget_report.md` | Re-run: validation rows are back. Test-day rows are unchanged. The validation result is a negative finding: 368 alerts a day for an aim of 100 (forest). |
| `streamlit_app.py` | The replay can use validation days. Campaign table shows link confidence. A new "LIVE · your network" section; the research pages fold into one "Research · LANL Cyber1" group. If the research data files are missing, only the research pages stop. |
| `tests/test_step8.py`, `tests/test_regressions_dec6.py` | A test for link confidence; the replay test checks that no replayed day sets its own threshold. |

Project files:

| File | What changed |
|---|---|
| `requirements.txt` | Adds the live part's packages (through `operational/requirements.txt`) and `mongomock` for its tests. |
| `requirements-lock.txt` | Every research package keeps its 6 Dec version; only the live part's packages are added. |
| `pyproject.toml` | Hides one deprecation warning from `mongomock` during tests. |
| `.gitignore` | Keeps `.venv`, and the live part's logs, run files and backups, out of GitHub. |

## New (56)

The live part, `operational/` (46 files):

- `lateral_ops/` (12 files): the service. `api.py` and `api_cases.py` (the API: sign-in, users, sources, events, alerts,
  incidents, notifications, rules, settings, metrics), `security.py` (passwords, sessions, roles), `events.py` (event
  checks), `db.py` (MongoDB collections, rules, indexes), `rules.py` (8 detection rules), `cases.py` (alerts, incidents,
  notifications), `worker.py` (the detection worker), `report.py` (incident PDF), `sender.py` (sends events from a
  source), `config.py` (settings), and `__init__.py`.
- `portal/` (13 files): the Corvane Instruments demo intranet, a made-up company (app, documents, 9 page templates, style).
- `collector/` (4 files): the Windows collector (event mapping, command-line scrubbing, log reading, checkpoint loop).
- `scripts/` (7 files): `lateral.py` (setup, start, stop, status, backup, restore), first administrator, intranet
  accounts, console password reset, database set-up, intranet and collector launchers.
- Windows batch files (7): `setup.bat`, `start.bat`, `stop.bat`, `status.bat`, `backup.bat`, `restore.bat`,
  `start_collector.bat`.
- `.env.example` (settings template), `LAN_GUIDE.md` (phone test on your own network), `requirements.txt`.

The console's live pages, `app/` (2 files): `live.py` (live dashboard, alert centre, incidents, notifications, event
explorer, devices and sources, rules, users, health, settings) and `live_api.py` (the console's link to the API).

Tests, `tests/` (7 files): `ops_helpers.py` and six test files for the API, detection, intranet, console, collector and
scripts. All 134 tests pass (78 research, 56 live).

And this file, `CHANGES_FROM_1.0.0.md`.

## Only on this laptop, never in a package

Made here by `setup.bat` and while LATERAL runs, never shared or put on GitHub: `.venv` (Python packages),
`operational\.env` (settings and keys), `operational\logs`, `operational\run`, `operational\backups` (password
hashes). The database itself is in MongoDB, not in this folder.

## Running each version

- **Release 1.0.0 (research only):** in `D:\Downloads\MCA_project_code\isolation-forest-baseline`,
  `streamlit run streamlit_app.py`, as before.
- **LATERAL v1:** `D:\Downloads\lateral_v1\operational\start.bat` (on a new computer, `setup.bat` first). The research
  pages are inside it as well, under "Research · LANL Cyber1".

Tests were run on Python 3.11, 3.12 and 3.13 (Linux). LATERAL v1's environment on your laptop uses Python 3.14.5: it
installed and ran there on 7 Dec, but the test suite has not been run on 3.14.

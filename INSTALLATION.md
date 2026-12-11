# Installing LATERAL (Operational Edition v1.0 beta)

For one Windows laptop that runs everything. Allow about 30 minutes the first time. Every command below is typed in a
Command Prompt in the project folder (the one with `streamlit_app.py`), unless it says otherwise.

## 1. What you need

| | Version | Notes |
|---|---|---|
| Windows | 10 or 11 | Tested on Windows 11 on 7 Dec 2026 (setup, start, API, worker, intranet, console, collector). |
| Python | 3.11 to 3.14 | The test suite passes on 3.11, 3.12 and 3.13 (Linux) and on 3.14.5 (Windows 11, the laptop). 3.10 does not work (Streamlit needs 3.11). |
| MongoDB Community Server | 6 or newer | Installed as a Windows service, listening on 127.0.0.1:27017 (the installer's default). No password is set: it is never opened to the network. |
| Sysmon (optional) | any recent | From Microsoft Sysinternals. Adds program starts with command lines, network connections and DNS lookups. |

No Docker, no cloud account, no paid service.

## 2. Unpack and create the Python environment

Unzip `LATERAL_Operational_Edition_v1.0_beta.zip`, for example to `D:\Downloads\lateral_v1`, then:

    cd /d D:\Downloads\lateral_v1
    py -3.13 -m venv .venv
    .venv\Scripts\python -m pip install -r requirements-lock.txt

`requirements-lock.txt` has the exact versions the tests passed with; `requirements.txt` has looser minimums if a
pinned version will not install on your Python. pywin32 is installed only on Windows.

## 3. First-time setup

    operational\setup.bat

It:
- copies `operational\.env.example` to `operational\.env` and writes random secrets into it (the intranet's signing key
  and the source keys);
- checks MongoDB answers on 127.0.0.1, creates the collections, validators and indexes;
- asks for the first console administrator's username and password (typed, never stored in a file);
- creates the demo intranet accounts and prints their passwords once (they are made up; keep the list private);
- registers the intranet and the Windows collector as event sources.

`.env` holds keys. Never share it or put it on GitHub; `.gitignore` already keeps it out.

## 4. Start and stop

    operational\start.bat        starts the API, the detection worker, the intranet and the console
    operational\stop.bat         stops them (or Ctrl+C in the start window)
    operational\status.bat       what is running, and whether each part answers

Then open the console at http://127.0.0.1:8501 and sign in with the administrator from step 3. The intranet is at
http://127.0.0.1:5000. Each start brings the database set-up up to date (new collections and indexes; nothing is
dropped).

## 5. The Windows collector (optional)

Right-click `operational\start_collector.bat` → Run as administrator. It reads the Security log (and Sysmon if it is
installed) and changes no Windows setting. `operational\LAN_GUIDE.md` explains which records Windows writes by default
and how to turn on process auditing if you want it.

To limit what it reads, set any of these to `false` in `operational\.env` and restart the collector:

    LATERAL_COLLECT_PROCESSES=true
    LATERAL_COLLECT_NETWORK=true
    LATERAL_COLLECT_DNS=true
    LATERAL_COLLECT_COMMAND_LINES=true

A kind switched off never leaves the computer. The DNS and connection rules then have nothing to work on.

## 6. Checking the installation

    .venv\Scripts\python -m pytest -q

should end with no failures and 10 skipped on Windows: the 8 that need a real MongoDB (below) and 2 that only run on
Linux (8 skipped on Linux). Then:

    operational\run_integration_tests.bat

runs those 8 against your MongoDB, in a throwaway database (`lateral_itest_<random>`) that it deletes afterwards. It
never opens LATERAL's own database. The result is saved in `operational\logs\integration_results.txt`.

## 7. Backups

    operational\backup.bat                       writes operational\backups\lateral-<time>.zip
    operational\restore.bat <file>               puts a backup back (stop LATERAL first)

Restore asks you to type RESTORE and saves the current data first. A backup holds password hashes and key hashes:
keep it private.

## 8. Moving to another computer

Copy the folder without `.venv`, `operational\.env`, `operational\logs`, `operational\run`, `operational\outbox` and
`operational\backups`. On the new computer do steps 2 to 4 again. If a copy of `.env` was ever shared, run
`operational\rotate_keys.bat` (LATERAL stopped) to replace every key.

## When something goes wrong

| What you see | What to do |
|---|---|
| "MongoDB is not reachable" | Start the service: Services → MongoDB Server → Start, or `net start MongoDB` as administrator. The worker and API retry by themselves. |
| The console says "Live service unreachable" | The API is not running. Run `status.bat`; start LATERAL again. The API log is `operational\logs\api.log`. |
| The dashboard says STALE | The reason is printed under it: the worker stopped (`start.bat` again), no source is connected, or a Windows source has sent nothing for 30 minutes. |
| Events stay "waiting" | The worker is not running, or it set events aside after errors: System health shows both, and `operational\logs\worker.log` has the error. |
| The collector says another collector is running | Only one collector may use the checkpoint. Close the other window. |
| A sign-in to the console says "locked" | Five wrong passwords lock that account for 15 minutes; other accounts still work. An administrator can reset a password with `operational\scripts\reset_console_password.py`. |
| Port 8000, 8501 or 5000 already in use | Another program has it. Change `LATERAL_API_PORT`, `LATERAL_CONSOLE_PORT` or `LATERAL_PORTAL_PORT` in `.env`. |
| `pip install` fails on one package | Use `requirements.txt` instead of the lock file, or a Python version from the table in step 1. |

Recovery after a crash needs nothing special: events waiting in the senders' outboxes are sent again (stored once),
events a worker was checking are picked up again when their lease runs out, and incidents and evidence are in MongoDB.

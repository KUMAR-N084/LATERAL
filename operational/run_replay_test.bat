@echo off
rem The live part tested on LANL: every event of every red-team user and 150 random other users (LANL days 6 to 15) goes
rem through the live API checks, the live rules, the behaviour model and the attack paths; days 12 to 15 are then graded
rem against LANL's red-team file. It uses its own database (lateral_replaytest), emptied first; LATERAL's live data and the
rem console are not touched. MongoDB must be running. It takes several hours (about 5 with 3 workers on the laptop);
rem keep this window open. To grade a finished run again in a minute or two: run_replay_test.bat --grade-only
rem Results: results\live_replay_report.md and results\live_replay_metrics.json.
setlocal
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" (
  echo Run setup.bat first.
  pause
  exit /b 1
)
if not exist "interim\auth_edges.parquet" (
  echo The hourly LANL tables are missing from the interim folder.
  pause
  exit /b 1
)
title LATERAL replay test (keep open)
".venv\Scripts\python.exe" -u operational\scripts\replay_test.py %*
echo.
echo Saved: results\live_replay_report.md and results\live_replay_metrics.json
pause

@echo off
rem Starts the API, the detection worker, the Corvane intranet and the console. Keep this window open.
rem Ctrl+C here, or stop.bat, stops everything. The Windows collector is separate: start_collector.bat.
setlocal
cd /d "%~dp0.."
title LATERAL (keep open)
if not exist ".venv\Scripts\python.exe" (
  echo Run setup.bat first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" operational\scripts\lateral.py start %*
pause

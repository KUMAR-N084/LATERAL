@echo off
rem The Windows collector: reads logons, failed logons and program starts from this computer's event logs.
rem Right-click this file and choose "Run as administrator" (the Security log needs it). It changes no Windows setting.
setlocal
cd /d "%~dp0"
title LATERAL Windows collector (keep open)
net session >nul 2>nul
if errorlevel 1 (
  echo This needs administrator rights to read the Security log.
  echo Right-click start_collector.bat and choose "Run as administrator".
  pause
  exit /b 1
)
"..\.venv\Scripts\python.exe" scripts\run_collector.py
pause

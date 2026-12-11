@echo off
rem Usage: restore.bat operational\backups\lateral-YYYYMMDD-HHMMSS.zip   (LATERAL must be stopped; it asks before changing anything)
setlocal
cd /d "%~dp0.."
if "%~1"=="" (
  echo Give the backup file, for example:  restore.bat operational\backups\lateral-20261208-101500.zip
  pause
  exit /b 1
)
".venv\Scripts\python.exe" operational\scripts\lateral.py restore "%~1"
pause

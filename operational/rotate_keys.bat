@echo off
rem New secret keys for the intranet and both sources. Stop LATERAL first (stop.bat).
setlocal
cd /d "%~dp0.."
".venv\Scripts\python.exe" operational\scripts\lateral.py rotate-keys
pause

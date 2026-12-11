@echo off
rem A zip of LATERAL's database in operational\backups. It holds password hashes: keep it private.
setlocal
cd /d "%~dp0.."
".venv\Scripts\python.exe" operational\scripts\lateral.py backup
pause

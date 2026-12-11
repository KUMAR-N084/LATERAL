@echo off
setlocal
cd /d "%~dp0.."
".venv\Scripts\python.exe" operational\scripts\lateral.py stop
pause

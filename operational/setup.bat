@echo off
rem LATERAL live part: first-time set-up. Safe to run again; it keeps what already exists.
rem Needs: Python 3.11 or newer, and the MongoDB Server service running on this computer.
setlocal
cd /d "%~dp0.."
echo.
echo === LATERAL setup ===
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>nul
if errorlevel 1 (
  echo Python 3.11 or newer was not found. Install it from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^).
  goto :end
)
if not exist ".venv\Scripts\python.exe" (
  echo Creating a private Python environment in .venv ...
  %PY% -m venv .venv
  if errorlevel 1 goto :end
)
echo Installing the exact package versions that were tested ^(a few minutes the first time^) ...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements-lock.txt
if errorlevel 1 (
  echo Package installation failed. Check the internet connection and run setup.bat again.
  goto :end
)
".venv\Scripts\python.exe" operational\scripts\lateral.py setup
:end
echo.
pause

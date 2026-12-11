@echo off
rem Requirement 34: the tests that need a real MongoDB. They use a throwaway database (lateral_itest_...) on this
rem computer's MongoDB and delete only that; LATERAL's own data is not touched. Results go to logs\integration_results.txt.
setlocal
cd /d "%~dp0.."
if "%LATERAL_TEST_MONGO_URI%"=="" set LATERAL_TEST_MONGO_URI=mongodb://127.0.0.1:27017
".venv\Scripts\python.exe" -m pytest tests\integration -v -rs > operational\logs\integration_results.txt 2>&1
type operational\logs\integration_results.txt
echo.
echo Saved to operational\logs\integration_results.txt
pause

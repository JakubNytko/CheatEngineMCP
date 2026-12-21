@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" bridge-panel.py
  goto :check_err
)
where py >nul 2>&1
if not errorlevel 1 (
  py -3 bridge-panel.py
  goto :check_err
)
where python >nul 2>&1
if not errorlevel 1 (
  python bridge-panel.py
  goto :check_err
)
echo Python environment missing. Install Python 3.11+ or run repair-environment.ps1 first.
pause
exit /b 1

:check_err
if errorlevel 1 pause

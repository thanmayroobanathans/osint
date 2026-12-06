@echo off
setlocal
cd /d "%~dp0"
echo === OSINT Engine setup ===
set "PYEXE="
where py >nul 2>nul && set "PYEXE=py -3"
if not defined PYEXE (where python >nul 2>nul && set "PYEXE=python")
if not defined PYEXE (
  echo Python was not found. Install Python 3.10-3.14 from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH" during install, then run this again.
  pause & exit /b 1
)
%PYEXE% -c "import sys; sys.exit(0 if (3,10)<=sys.version_info[:2]<=(3,14) else 1)"
if errorlevel 1 (
  echo You need Python 3.10 to 3.14. Your version:
  %PYEXE% --version
  pause & exit /b 1
)
if not exist .venv (
  echo Creating virtual environment...
  %PYEXE% -m venv .venv || (echo Could not create .venv & pause & exit /b 1)
)
echo Installing packages (takes a few minutes the first time)...
.venv\Scripts\python.exe -m pip install --upgrade pip -q
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 (echo. & echo Install failed - see the error above. & pause & exit /b 1)
echo.
echo Setup finished. Double-click run.bat to start.
pause

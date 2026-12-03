@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
  echo Python launcher "py" not found.
  echo Install Python 3.11 or newer and enable the Python launcher.
  pause
  exit /b 1
)

py -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)"
if errorlevel 1 (
  echo Python 3.11 or newer is required. Your default "py" version is too old.
  echo Install a newer Python version, then run this file again.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  py -m venv .venv
  if errorlevel 1 (
    echo Could not create virtual environment.
    pause
    exit /b 1
  )
)

if not exist ".env" (
  echo Creating local environment file with a random session secret...
  py -c "from pathlib import Path; import secrets; s=Path('.env.example').read_text(encoding='utf-8'); s=s.replace('GENERATED_BY_INSTALL_BAT',secrets.token_urlsafe(48)); Path('.env').write_text(s,encoding='utf-8')"
  if errorlevel 1 (
    echo Could not create .env.
    pause
    exit /b 1
  )
)

echo Installing/updating dependencies (one-time setup)...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 (
  echo pip upgrade failed.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed. Check your internet connection.
  pause
  exit /b 1
)

echo.
echo NEURO-DEFEND setup completed.
echo Double-click run.bat to start the application.
pause

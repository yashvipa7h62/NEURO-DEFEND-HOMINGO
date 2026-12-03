@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Please run install.bat once before starting the app.
  pause
  exit /b 1
)
if not exist ".env" (
  echo .env is missing. Run install.bat again to create it.
  pause
  exit /b 1
)
start "" http://127.0.0.1:8000
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

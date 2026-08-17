@echo off
title CERT-In Watch - Threat Radar Dashboard
echo ===================================================
echo       CERT-In Watch - Threat Radar Launcher
echo ===================================================
echo.

cd /d "%~dp0"

IF NOT EXIST "venv\Scripts\python.exe" (
    echo [1/3] Setting up Python virtual environment...
    python -m venv venv
    echo [2/3] Installing dependencies...
    venv\Scripts\pip.exe install -r requirements.txt
) ELSE (
    echo [1/2] Virtual environment ready.
)

echo [2/2] Launching CERT-In Threat Dashboard...
start "" http://127.0.0.1:8787

echo.
echo ===================================================
echo  Dashboard running at: http://127.0.0.1:8787
echo  Press Ctrl+C in this window to stop the server.
echo ===================================================
echo.

venv\Scripts\uvicorn.exe cert_in_watch.api:app --host 127.0.0.1 --port 8787
pause

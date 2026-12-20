@echo off
title OT-Recon Web UI Launcher
python -c "import flask, ot_recon.webapp.server" >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [!] The web UI dependency Flask is not installed for this Python.
    echo Install it with the same Python, then run this file again:
    echo     python -m pip install -e ".[web]"
    pause
    exit /b 1
)
echo Starting OT-Recon Web UI...
python -m ot_recon.webapp.server %*
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] OT-Recon Web UI stopped with an error.
    echo Ensure dependencies are installed:
    echo     python -m pip install -e ".[web]"
    pause
)

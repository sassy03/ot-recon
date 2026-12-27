@echo off
setlocal
title OT-Recon Web UI Launcher
pushd "%~dp0" || (
    echo [!] Cannot open the OT-Recon folder.
    pause
    exit /b 1
)
python -c "import flask" >nul 2>&1
if errorlevel 1 (
    echo [!] Check that Python and Flask are installed for this interpreter.
    echo     python -m pip install -e ".[web]"
    popd
    pause
    exit /b 1
)
echo Starting OT-Recon Web UI...
python -m ot_recon.webapp.server %*
set "result=%ERRORLEVEL%"
popd
if not "%result%"=="0" (
    echo.
    echo [!] OT-Recon Web UI stopped with an error. See the message above.
    echo If a requested port is unavailable, try run-web.bat --port 0
    pause
)
exit /b %result%

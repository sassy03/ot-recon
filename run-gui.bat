@echo off
title OT-Recon GUI Launcher
python -c "import gooey, six" >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [!] The GUI dependencies are not installed for this Python.
    echo Install them with the same Python, then run this file again:
    echo     python -m pip install -e ".[gui]"
    pause
    exit /b 1
)
echo Starting OT-Recon GUI...
python -m ot_recon.gui %*
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] Failed to launch OT-Recon GUI.
    echo Ensure required dependencies are installed:
    echo     python -m pip install -e ".[gui]"
    pause
)

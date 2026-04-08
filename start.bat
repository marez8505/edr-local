@echo off
REM EDR Local - Start Script (Windows)
REM Usage: start.bat
REM        set EDR_PORT=9000 && start.bat   (custom port)

setlocal EnableDelayedExpansion

cd /d "%~dp0"

echo ============================================
echo  EDR Local - Endpoint Detection ^& Response
echo ============================================

REM Check for Python
where python >nul 2>&1
if errorlevel 1 (
    where python3 >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Python 3.8+ not found in PATH.
        echo Download from: https://www.python.org/downloads/
        pause
        exit /b 1
    )
    set PYTHON=python3
) else (
    set PYTHON=python
)

echo [INFO] Using: %PYTHON%

REM Create virtual environment if not present
if not exist "venv\" (
    echo [INFO] Creating virtual environment...
    %PYTHON% -m venv venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
)

REM Activate
call venv\Scripts\activate.bat

REM Install dependencies
echo [INFO] Installing dependencies...
pip install -r backend\requirements.txt -q --upgrade
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies.
    pause
    exit /b 1
)

REM Set port
if not defined EDR_PORT set EDR_PORT=8743

echo [INFO] Starting EDR Local on http://127.0.0.1:%EDR_PORT%
echo [INFO] Open your browser to: http://127.0.0.1:%EDR_PORT%
echo [INFO] Press Ctrl+C to stop.
echo --------------------------------------------

python backend\app.py

pause

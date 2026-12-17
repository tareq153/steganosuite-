@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1
title SteganoSuite - Windows Launcher

cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

echo ============================================================
echo   SteganoSuite - Setup ^& Launcher ^(Windows^)
echo ============================================================
echo.

if not exist "app.py" (
    echo [ERROR] app.py was not found in this folder!
    echo Please EXTRACT the ZIP file first ^(Right-click ^> Extract All^),
    echo then double-click run.bat inside the extracted folder.
    echo.
    pause
    exit /b 1
)

:: [1/3] Detect Python 3.10+ (avoids Microsoft Store stub)
set "PY_CMD="

py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=py -3"
    goto :python_found
)

python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=python"
    goto :python_found
)

python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=python3"
    goto :python_found
)

echo [ERROR] Python 3.10 or newer is required and was not found.
echo.
echo Download Python from: https://www.python.org/downloads/
echo IMPORTANT: Check "Add python.exe to PATH" during installation,
echo then run this file again.
echo.
pause
exit /b 1

:python_found
for /f "delims=" %%V in ('%PY_CMD% --version 2^>^&1') do set "PY_VER=%%V"
echo [1/3] Found %PY_VER% ^(%PY_CMD%^)

:: [2/3] Create/use isolated virtual environment (.venv)
set "USE_VENV=1"
set "VENV_PY=%~dp0.venv\Scripts\python.exe"

if not exist "%VENV_PY%" (
    echo [2/3] Creating virtual environment ^(.venv^)...
    %PY_CMD% -m venv ".venv"
    if errorlevel 1 (
        echo [WARNING] Could not create .venv; falling back to system Python.
        set "USE_VENV=0"
    )
)

:: Check required packages; install only when missing or outdated
if "%USE_VENV%"=="1" (
    "%VENV_PY%" -c "import gradio, pypdf, cryptography, PIL, numpy; assert int(gradio.__version__.split('.')[0]) >= 6" >nul 2>&1
) else (
    %PY_CMD% -c "import gradio, pypdf, cryptography, PIL, numpy; assert int(gradio.__version__.split('.')[0]) >= 6" >nul 2>&1
)

if errorlevel 1 (
    echo [2/3] Installing required libraries from requirements.txt...
    echo       ^(First run takes 1-3 minutes depending on internet speed^)
    echo.
    if "%USE_VENV%"=="1" (
        "%VENV_PY%" -m pip install --upgrade pip
        "%VENV_PY%" -m pip install -r "requirements.txt"
    ) else (
        %PY_CMD% -m pip install --user --upgrade pip
        %PY_CMD% -m pip install --user -r "requirements.txt"
    )
    if errorlevel 1 (
        echo.
        echo [ERROR] Library installation failed. Check your internet connection and try again.
        pause
        exit /b 1
    )
) else (
    echo [2/3] All required libraries are already installed.
)

:: [3/3] Launch SteganoSuite
echo.
echo [3/3] Starting SteganoSuite...
echo       Browser will open automatically at: http://127.0.0.1:7860
echo       Keep this window open while using the app ^(Press Ctrl+C to stop^).
echo.

if "%USE_VENV%"=="1" (
    "%VENV_PY%" "app.py"
) else (
    %PY_CMD% "app.py"
)

if errorlevel 1 (
    echo.
    echo [ERROR] SteganoSuite stopped with an error.
    pause
    exit /b 1
)

pause
endlocal

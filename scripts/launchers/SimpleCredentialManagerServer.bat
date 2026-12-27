@echo off
setlocal ENABLEDELAYEDEXPANSION

REM Move to project root (two directories up from scripts/launchers)
cd /d "%~dp0..\.."

set "PYTHON_EXE="

where python >nul 2>&1
if %errorlevel%==0 (
    set "PYTHON_EXE=python"
) else (
    where py >nul 2>&1
    if %errorlevel%==0 (
        set "PYTHON_EXE=py"
    )
)

if not defined PYTHON_EXE (
    echo [ERROR] Python was not found in PATH.
    echo Please install Python 3.9+ and make sure "python" or "py" works from Command Prompt.
    pause
    exit /b 1
)

echo Using Python executable: %PYTHON_EXE%
echo.

if not defined SCM_HOST set "SCM_HOST=127.0.0.1"
if not defined SCM_PORT set "SCM_PORT=8080"

if exist "container\requirements-server.txt" (
    echo Installing/Updating server dependencies from container\requirements-server.txt ...
    "%PYTHON_EXE%" -m pip install -r "container\requirements-server.txt"
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to install server dependencies.
        pause
        exit /b 1
    )
) else if exist requirements.txt (
    echo Installing/Updating dependencies from requirements.txt ...
    "%PYTHON_EXE%" -m pip install -r requirements.txt
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to install dependencies from requirements.txt.
        pause
        exit /b 1
    )
)

set "PREFIX_ARG="
if defined SCM_PREFIX (
    set "PREFIX_ARG=--prefix %SCM_PREFIX%"
)

echo.
echo Starting Simple Credential Manager Server on http://%SCM_HOST%:%SCM_PORT% ...
echo (Override defaults with SCM_HOST, SCM_PORT, or SCM_PREFIX environment variables.)
echo Press Ctrl+C to stop the server.
echo.

"%PYTHON_EXE%" "SimpleCredentialManagerCli.py" server start --host "%SCM_HOST%" --port "%SCM_PORT%" %PREFIX_ARG% %*

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] SCM Server exited with code %errorlevel%.
    pause
    exit /b %errorlevel%
)

endlocal
exit /b 0

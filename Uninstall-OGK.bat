@echo off
title OGK - Go cai dat hop phap (Can mat khau phu huynh)

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"

if exist "%VENV_PY%" (
    "%VENV_PY%" "%ROOT%\uninstall_helper.py"
) else (
    python "%ROOT%\uninstall_helper.py"
)
exit /b %errorlevel%

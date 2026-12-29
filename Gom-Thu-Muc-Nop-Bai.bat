@echo off
chcp 65001 >nul
title OGK - Gom thu muc nop do an sach dep

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\_gom_nop_bai.ps1" -RepoRoot "%ROOT%"
echo.
pause
exit /b %errorlevel%

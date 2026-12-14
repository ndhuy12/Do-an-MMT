@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

echo [1/4] Dang tao moi truong ao (.venv)...
REM Luu y: khong dung %%errorlevel%% ben trong khoi ( ) vi bi mo rong luc parse -> dung "if not errorlevel 1".
set "HAS_UV=0"
where uv >nul 2>&1
if not errorlevel 1 set "HAS_UV=1"
set "HAS_PY=0"
where py >nul 2>&1
if not errorlevel 1 set "HAS_PY=1"

if not exist "%ROOT%\.venv\Scripts\python.exe" (
    if "%HAS_UV%"=="1" (
        uv venv --seed "%ROOT%\.venv"
    ) else if "%HAS_PY%"=="1" (
        py -m venv "%ROOT%\.venv"
    ) else (
        python -m venv "%ROOT%\.venv"
    )
)

set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"
if not exist "%VENV_PY%" (
    echo [LOI] Khong tim thay Python hoac uv de tao .venv!
    pause
    exit /b 1
)

echo [2/4] Dang cai dat thu vien...
set "BACKEND_REQ=%ROOT%\backend-server\ogk-server\requirements.txt"
if not exist "%BACKEND_REQ%" (
    echo [LOI] Khong tim thay %BACKEND_REQ%
    goto :err
)
if "%HAS_UV%"=="1" (
    uv pip install --python "%VENV_PY%" -r "%BACKEND_REQ%" || goto :err
    if exist "%ROOT%\child-agent\requirements.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\child-agent\requirements.txt" || goto :err
    if exist "%ROOT%\parent-app\requirements_tv1.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\parent-app\requirements_tv1.txt" || goto :err
) else (
    "%VENV_PY%" -m pip install --upgrade pip
    "%VENV_PY%" -m pip install -r "%BACKEND_REQ%" || goto :err
    if exist "%ROOT%\child-agent\requirements.txt" "%VENV_PY%" -m pip install -r "%ROOT%\child-agent\requirements.txt" || goto :err
    if exist "%ROOT%\parent-app\requirements_tv1.txt" "%VENV_PY%" -m pip install -r "%ROOT%\parent-app\requirements_tv1.txt" || goto :err
)

echo [3/4] Dang cai dat Service OGKAgent (child-agent)...
cd /d "%ROOT%\child-agent\src"
"%VENV_PY%" .\main_service.py --startup auto install
if errorlevel 1 "%VENV_PY%" .\main_service.py --startup auto update
sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000

echo [4/4] Vo hieu hoa Service OGKAgentService cu (tranh trung cong DNS 53 voi OGKAgent)...
REM OGKAgent (child-agent) da nhung san InfraEngine: DNS Proxy :53 + ProcessGuard + DNS Lock.
REM Chay them OGKAgentService se co 2 tien trinh cung bind 127.0.0.1:53 (SO_REUSEADDR) -> mat chan web.
sc query OGKAgentService >nul 2>&1
if not errorlevel 1 (
    sc stop OGKAgentService >nul 2>&1
    sc config OGKAgentService start= demand >nul 2>&1
    sc failure OGKAgentService reset= 0 actions= "" >nul 2>&1
)

echo.
echo Cai dat hoan tat! Bay gio ban co the chay Start-OGK.bat.
pause
exit /b 0

:err
echo.
echo [LOI] Qua trinh cai dat thu vien bi that bai!
pause
exit /b 1
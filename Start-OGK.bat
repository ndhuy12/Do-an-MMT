@echo off
setlocal EnableExtensions

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "SELF_BAT=%~f0"

set "VENV_PYW=%ROOT%\.venv\Scripts\pythonw.exe"
set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"
set "TRAY_PY=%ROOT%\child-agent\src\tray_ui\tray_app.py"

if not exist "%VENV_PY%" goto :missing_venv
"%VENV_PY%" -c "import pystray, tkinter, win32pipe" >nul 2>&1
if errorlevel 1 goto :missing_venv

if not exist "%VENV_PYW%" set "VENV_PYW=%VENV_PY%"

net session >nul 2>&1
if errorlevel 1 (
    REM Khoi chay Tray App ngay trong phien nguoi dung hien tai (non-elevated) de icon luon hien tren khay he thong
    set "PYTHONPATH=%ROOT%\child-agent\src"
    start "" "%VENV_PYW%" "%TRAY_PY%"

    REM Nang quyen Administrator de khoi dong Server + Service, cho hoan tat roi dam bao Tray App van dang chay
    powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Start-Process -FilePath $env:SELF_BAT -ArgumentList '--elevated' -Verb RunAs -Wait"
    start "" "%VENV_PYW%" "%TRAY_PY%"
    exit /b 0
)

set "SERVER_DIR=%ROOT%\backend-server\ogk-server"
if not exist "%SERVER_DIR%\app\main.py" set "SERVER_DIR=%ROOT%\backend-server"

if exist "%SERVER_DIR%\scripts\gen_cert.py" (
    if not exist "%SERVER_DIR%\certs\server.crt" (
        pushd "%SERVER_DIR%"
        "%VENV_PY%" scripts\gen_cert.py >nul 2>&1
        popd
    )
)

REM Chi khoi dong uvicorn neu cong 8443 chua co Server lang nghe
powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$listening = Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue; $mainPy = Join-Path $env:SERVER_DIR 'app\main.py'; if (-not $listening -and (Test-Path $mainPy)) { $cert = if (Test-Path (Join-Path $env:SERVER_DIR 'certs\server.crt')) { 'certs\server.crt' } else { '.\cert.pem' }; $key = if (Test-Path (Join-Path $env:SERVER_DIR 'certs\server.key')) { 'certs\server.key' } else { '.\key.pem' }; $outLog = Join-Path $env:ROOT 'server.log'; $errLog = Join-Path $env:ROOT 'server_err.log'; Start-Process -FilePath $env:VENV_PY -WorkingDirectory $env:SERVER_DIR -ArgumentList '-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8443','--ssl-keyfile',$key,'--ssl-certfile',$cert -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden }"

timeout /t 3 /nobreak >nul

"%VENV_PY%" "%ROOT%\pair_helper.py"

REM Dung OGKAgentService (neu co) de tranh xung dot cong UDP 53 voi OGKAgent
sc.exe stop OGKAgentService >nul 2>&1

REM Dam bao Service OGKAgent tro dung duong dan thu muc hien tai, co du DLL .venv va ipc_token.txt
pushd "%ROOT%\child-agent\src"
"%VENV_PY%" .\main_service.py --startup auto update >nul 2>&1
if errorlevel 1 (
    "%VENV_PY%" .\main_service.py --startup auto install >nul 2>&1
)
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000 >nul 2>&1
sc.exe failureflag OGKAgent 1 >nul 2>&1

"%VENV_PY%" .\main_service.py restart --wait 10 >nul 2>&1
if errorlevel 1 (
    "%VENV_PY%" .\main_service.py start >nul 2>&1
    if errorlevel 1 sc.exe start OGKAgent >nul 2>&1
)
popd

ipconfig /flushdns >nul 2>&1

REM Cap nhat Registry Startup de Tray App tu dong chay nen sau moi lan khoi dong may
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v OGKTrayApp /t REG_SZ /d "\"%VENV_PYW%\" \"%TRAY_PY%\"" /f >nul 2>&1

REM Neu nguoi dung chuot phai chon "Run as administrator" truc tiep, khoi chay Tray App luon
if /i not "%~1"=="--elevated" (
    set "PYTHONPATH=%ROOT%\child-agent\src"
    start "" "%VENV_PYW%" "%TRAY_PY%"
)
exit /b 0

:missing_venv
powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show('Moi truong .venv chua duoc cai dat hoac duoc sao chep tu may khac. Vui long chay Setup-OGK.bat truoc!', 'OGK')"
exit /b 1

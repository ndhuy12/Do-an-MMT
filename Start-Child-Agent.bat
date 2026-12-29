@echo off
title OGK - Ket noi & Khoi dong Agent (May Con)

net session >nul 2>&1
if not errorlevel 1 goto :is_admin
echo Dang yeu cau quyen Administrator...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b 0

:is_admin
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "OGK_ROOT=%ROOT%"
set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"

if not exist "%VENV_PY%" goto :venv_broken
"%VENV_PY%" -c "import sys" >nul 2>&1
if errorlevel 1 goto :venv_broken
goto :venv_ok

:venv_broken
echo [LOI] Moi truong ao .venv chua duoc tao hoac bi hong.
echo Hay chay Setup-OGK.bat (Run as administrator) tren May Con truoc!
pause
exit /b 1

:venv_ok
echo ==============================================================
echo   OPENGUARD KIDS - KET NOI & KHOI DONG AGENT (MAY CON)
echo ==============================================================
echo.

set "CUR_URL="
set "HAS_PAIRED=0"
set "DEFAULT_IP=192.168.234.1"

cd /d "%ROOT%"
for /f "usebackq tokens=1,* delims==" %%A in (`.venv\Scripts\python.exe lan_helper.py status`) do (
    if "%%A"=="URL" set "CUR_URL=%%B"
    if "%%A"=="PAIRED" set "HAS_PAIRED=%%B"
    if "%%A"=="DEFAULT_IP" set "DEFAULT_IP=%%B"
)

if "%HAS_PAIRED%"=="1" goto :already_paired
goto :configure_remote

:already_paired
echo May Con nay da ghep doi voi Server: %CUR_URL%
echo   [Enter] Khoi dong nhanh Agent va bieu tuong khay (khong can nhap ma lai)
echo   [R]     Doi IP May Cha hoac ghep doi lai bang ma 8 ky tu moi
echo.
set "MODE="
set /p "MODE=Chon [Enter hoac R]: "
if /i "%MODE%"=="R" goto :configure_remote
goto :start_agent

:configure_remote
echo Nhap dia chi IP (hoac ten mien) cua May Cha dang chay Start-Server-LAN.bat.
set "SERVER_IP="
set /p "SERVER_IP=IP May Cha [mac dinh %DEFAULT_IP%]: "
if "%SERVER_IP%"=="" set "SERVER_IP=%DEFAULT_IP%"
echo.

"%VENV_PY%" "%ROOT%\lan_helper.py" configure-child "%SERVER_IP%"
if errorlevel 1 goto :cfg_err

echo [3/4] Dang mo hop thoai nhap ma ghep doi 8 ky tu...
echo       (Lay ma 8 ky tu tu Dashboard tren May Cha -^> tab Thiet bi cua con)
"%VENV_PY%" "%ROOT%\pair_helper.py"

:start_agent
echo [4/4] Dang khoi dong dich vu OGKAgent va bieu tuong khay (Tray UI)...

REM Tat cac tien trinh console/service cu tranh trung cong DNS 53
powershell -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -match 'python') -and ($_.CommandLine -like '*main_service.py*--console*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
sc stop OGKAgentService >nul 2>&1
sc config OGKAgentService start= demand >nul 2>&1

cd /d "%ROOT%\child-agent\src"
"%VENV_PY%" .\main_service.py --startup auto update >> "%ROOT%\agent_start.log" 2>&1
if errorlevel 1 "%VENV_PY%" .\main_service.py --startup auto install >> "%ROOT%\agent_start.log" 2>&1
sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000 >nul 2>&1
sc failureflag OGKAgent 1 >nul 2>&1
"%VENV_PY%" .\main_service.py restart --wait 10 >> "%ROOT%\agent_start.log" 2>&1

powershell -NoProfile -WindowStyle Hidden -Command "$ok=$false; for($i=0;$i -lt 10;$i++){ if ([System.IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\OGK_Agent_IPC_v1') { $ok=$true; break }; Start-Sleep -Milliseconds 500 }; if(-not $ok){ exit 1 }"
if not errorlevel 1 goto :agent_ready

REM Fallback chay nen quyen Admin neu Windows Service bi chan
sc stop OGKAgent >nul 2>&1
powershell -NoProfile -WindowStyle Hidden -Command "$root=$env:OGK_ROOT; $py=Join-Path $root '.venv\Scripts\python.exe'; $wd=Join-Path $root 'child-agent\src'; Start-Process -FilePath $py -WorkingDirectory $wd -ArgumentList '.\main_service.py','--console' -RedirectStandardOutput (Join-Path $root 'agent_console.log') -RedirectStandardError (Join-Path $root 'agent_console_err.log') -WindowStyle Hidden"
powershell -NoProfile -WindowStyle Hidden -Command "$ok=$false; for($i=0;$i -lt 16;$i++){ if ([System.IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\OGK_Agent_IPC_v1') { $ok=$true; break }; Start-Sleep -Milliseconds 500 }; if(-not $ok){ exit 1 }"
if not errorlevel 1 goto :agent_ready

echo [LOI] Khong khoi dong duoc OGKAgent! Kiem tra log tai %ROOT%\agent_start.log
pause
exit /b 1

:agent_ready
ipconfig /flushdns >nul 2>&1

REM Tat cac ban Tray UI cu de khong bi 2 bieu tuong khien
powershell -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*tray_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
set "PYTHONPATH=%ROOT%\child-agent\src"
powershell -NoProfile -WindowStyle Hidden -Command "$root=$env:OGK_ROOT; $pyw=Join-Path $root '.venv\Scripts\pythonw.exe'; $wd=Join-Path $root 'child-agent\src'; Start-Process -FilePath $pyw -WorkingDirectory $wd -ArgumentList '.\tray_ui\tray_app.py'"

echo.
echo Hoan tat! Bieu tuong khien OpenGuard Kids da hien o goc khay he thong.
timeout /t 3 >nul
exit /b 0

:cfg_err
echo.
pause
exit /b 1

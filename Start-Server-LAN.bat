@echo off
title OGK - Khoi dong Server cho mang LAN / May ao (May Cha)

net session >nul 2>&1
if not errorlevel 1 goto :is_admin
echo Dang yeu cau quyen Administrator...
if "%~1"=="" goto :elevate_noargs
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1' -Verb RunAs"
exit /b 0
:elevate_noargs
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b 0

:is_admin
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "OGK_ROOT=%ROOT%"
set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"
set "SERVER_DIR=%ROOT%\backend-server\ogk-server"
set "REGEN_ARG=%~1"

if not exist "%VENV_PY%" goto :venv_broken
"%VENV_PY%" -c "import sys" >nul 2>&1
if errorlevel 1 goto :venv_broken
goto :venv_ok

:venv_broken
echo [LOI] Moi truong ao .venv chua duoc tao hoac bi hong.
echo Hay chay Setup-OGK.bat (Run as administrator) truoc!
pause
exit /b 1

:venv_ok
REM Dam bao SQLAlchemy chay duoc neu Windows Smart App Control chan file .pyd
"%VENV_PY%" -c "import sqlalchemy" >nul 2>&1
if not errorlevel 1 goto :sqlalchemy_ok
"%VENV_PY%" -c "import pathlib, sys; base = pathlib.Path(sys.prefix)/'Lib'/'site-packages'/'sqlalchemy'; [p.unlink() for p in base.rglob('*.pyd') if p.with_name(p.name.split('.')[0]+'.py').exists()]"
:sqlalchemy_ok

echo ==============================================================
echo   OPENGUARD KIDS - KHOI DONG SERVER CHE DO MANG LAN / MAY AO
echo ==============================================================
echo.

echo [1/4] Dang kiem tra IP va chung chi TLS (HTTPS)...
"%VENV_PY%" "%ROOT%\lan_helper.py" ensure-cert %REGEN_ARG%
if errorlevel 1 goto :cert_err

echo [2/4] Dang mo cong Windows Firewall 8443 cho mang LAN / VM...
netsh advfirewall firewall delete rule name="OGK_Server_8443" >nul 2>&1
netsh advfirewall firewall add rule name="OGK_Server_8443" dir=in action=allow protocol=TCP localport=8443 profile=any >nul 2>&1

echo [3/4] Dang khoi chay OGK-Server tren 0.0.0.0:8443...
del /f /q "%ROOT%\server.log" "%ROOT%\server_err.log" >nul 2>&1
powershell -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*uvicorn*app.main:app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
powershell -NoProfile -WindowStyle Hidden -Command "$root = $env:OGK_ROOT; $py = Join-Path $root '.venv\Scripts\python.exe'; $wd = Join-Path $root 'backend-server\ogk-server'; Start-Process -FilePath $py -WorkingDirectory $wd -ArgumentList '-m','uvicorn','app.main:app','--host','0.0.0.0','--port','8443','--ssl-keyfile','certs\server.key','--ssl-certfile','certs\server.crt' -RedirectStandardOutput (Join-Path $root 'server.log') -RedirectStandardError (Join-Path $root 'server_err.log') -WindowStyle Hidden"

powershell -NoProfile -WindowStyle Hidden -Command "$ok=$false; for($i=0;$i -lt 30;$i++){ try { $c=New-Object System.Net.Sockets.TcpClient('127.0.0.1',8443); $c.Close(); $ok=$true; break } catch { Start-Sleep -Milliseconds 500 } }; if(-not $ok){ exit 1 }"
if errorlevel 1 goto :server_err

echo [4/4] OGK-Server da san sang!
echo.
echo ---------------- THONG TIN KET NOI TU MAY CON ----------------
"%VENV_PY%" "%ROOT%\lan_helper.py" show-info
echo --------------------------------------------------------------
echo.
echo Luu y: May Cha chi chay Server (KHONG bat Agent/DNS Lock tren may nay).
echo        Neu doi mang/IP moi, chay: Start-Server-LAN.bat --regen
echo.

start "" "https://127.0.0.1:8443"

echo Tuy chon nhanh cho May Con / May ao VMware lan dau ket noi:
echo   [1] Bat kenh truyen nhanh ca.crt + pin.txt (cong 8000) de May Con tu tai
echo   [Enter] Dong cua so nay (OGK-Server van chay nen binh thuong)
echo.
set "CHOICE="
set /p "CHOICE=Chon [1 hoac Enter]: "
if "%CHOICE%"=="1" goto :serve_certs
exit /b 0

:serve_certs
echo.
echo Dang mo kenh truyen chung chi tam thoi tai cong 8000...
echo Tren May Con, hay chay Start-Child-Agent.bat va nhap IP May Cha.
echo Sau khi May Con ghep doi xong, bam Ctrl+C tai day de dong cong 8000!
echo.
netsh advfirewall firewall delete rule name="OGK_Temp_8000" >nul 2>&1
netsh advfirewall firewall add rule name="OGK_Temp_8000" dir=in action=allow protocol=TCP localport=8000 profile=any >nul 2>&1
cd /d "%SERVER_DIR%\certs"
"%VENV_PY%" -m http.server 8000
netsh advfirewall firewall delete rule name="OGK_Temp_8000" >nul 2>&1
exit /b 0

:cert_err
echo.
echo [LOI] Khong kiem tra hoac sinh duoc chung chi TLS!
pause
exit /b 1

:server_err
echo.
echo [LOI] Khong khoi dong duoc OGK-Server tren cong 8443!
echo Xem chi tiet tai: %ROOT%\server_err.log
if exist "%ROOT%\server_err.log" type "%ROOT%\server_err.log"
pause
exit /b 1

@echo off
net session >nul 2>&1
if not errorlevel 1 goto :is_admin
powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b 0

:is_admin
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

set "VENV_PYW=%ROOT%\.venv\Scripts\pythonw.exe"
set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"

if not exist "%VENV_PY%" goto :venv_broken
"%VENV_PY%" -c "import sys" >nul 2>&1
if errorlevel 1 goto :venv_broken
goto :venv_ok

:venv_broken
powershell -NoProfile -Command "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show('Moi truong ao .venv chua duoc tao hoac bi hong (do copy .venv tu may tinh khac sang).' + [Environment]::NewLine + [Environment]::NewLine + 'Vui long chay lai Setup-OGK.bat (Run as administrator) truoc khi chay Start-OGK.bat!', 'OGK')"
exit /b 1

:venv_ok
if exist "%ROOT%\backend-server\ogk-server\certs\server.crt" goto :cert_ready
cd /d "%ROOT%\backend-server\ogk-server"
"%VENV_PY%" scripts\gen_cert.py
:cert_ready

REM Dam bao SQLAlchemy khong bi Windows Smart App Control chan file Cython .pyd
"%VENV_PY%" -c "import sqlalchemy" >nul 2>&1
if not errorlevel 1 goto :sqlalchemy_ok
"%VENV_PY%" -c "import pathlib, sys; base = pathlib.Path(sys.prefix)/'Lib'/'site-packages'/'sqlalchemy'; [p.unlink() for p in base.rglob('*.pyd') if p.with_name(p.name.split('.')[0]+'.py').exists()]"
:sqlalchemy_ok

REM Xoa log cu truoc khi khoi dong de khong hien thi nham loi cu tu may khac
del /f /q "%ROOT%\server.log" "%ROOT%\server_err.log" "%ROOT%\agent_start.log" "%ROOT%\agent_console.log" "%ROOT%\agent_console_err.log" >nul 2>&1

powershell -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*uvicorn*app.main:app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
powershell -NoProfile -WindowStyle Hidden -Command "try { Start-Process -FilePath '%VENV_PY%' -WorkingDirectory '%ROOT%\backend-server\ogk-server' -ArgumentList '-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8443','--ssl-keyfile','certs\server.key','--ssl-certfile','certs\server.crt' -RedirectStandardOutput '%ROOT%\server.log' -RedirectStandardError '%ROOT%\server_err.log' -WindowStyle Hidden -ErrorAction Stop } catch { $_.Exception.Message | Set-Content -LiteralPath '%ROOT%\server_err.log' -Encoding UTF8 }"

REM Cho den khi OGK-Server thuc su lang nghe tren cong 8443 (toi da 15 giay)
powershell -NoProfile -WindowStyle Hidden -Command "$ok=$false; for($i=0;$i -lt 30;$i++){ try { $c=New-Object System.Net.Sockets.TcpClient('127.0.0.1',8443); $c.Close(); $ok=$true; break } catch { Start-Sleep -Milliseconds 500 } }; if(-not $ok){ exit 1 }"
if not errorlevel 1 goto :server_ready
powershell -NoProfile -Command "Add-Type -AssemblyName PresentationFramework; $err = if (Test-Path -LiteralPath '%ROOT%\server_err.log') { (Get-Content -LiteralPath '%ROOT%\server_err.log' -Tail 12) -join [Environment]::NewLine } else { 'Khong co log.' }; [System.Windows.MessageBox]::Show('Khong khoi dong duoc OGK-Server (https://127.0.0.1:8443).' + [Environment]::NewLine + [Environment]::NewLine + $err + [Environment]::NewLine + [Environment]::NewLine + 'Xem chi tiet tai: %ROOT%\server_err.log', 'Loi OGK-Server')"
exit /b 1

:server_ready
REM Tu dong mo trang web Phu huynh tren trinh duyet mac dinh
start "" "https://127.0.0.1:8443"

"%VENV_PY%" "%ROOT%\pair_helper.py"

REM Dung tien trinh OGKAgent console cu (neu co) va dung OGKAgentService cu de tranh trung cong DNS 53
powershell -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -match 'python') -and ($_.CommandLine -like '*main_service.py*--console*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
cd /d "%ROOT%\parent-app"
"%VENV_PY%" -m ogk_infra.windows_service stop >nul 2>&1
sc config OGKAgentService start= demand >nul 2>&1

cd /d "%ROOT%\child-agent\src"
REM Cap nhat lai binPath cua service va dam bao SCM Recovery tu khoi dong lai sau 5s neu bi kill
"%VENV_PY%" .\main_service.py --startup auto update >> "%ROOT%\agent_start.log" 2>&1
if errorlevel 1 "%VENV_PY%" .\main_service.py --startup auto install >> "%ROOT%\agent_start.log" 2>&1
sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000 >nul 2>&1
sc failureflag OGKAgent 1 >nul 2>&1
"%VENV_PY%" .\main_service.py restart --wait 10 >> "%ROOT%\agent_start.log" 2>&1

REM Kiem tra Named Pipe OGK_Agent_IPC_v1 thuc su da san sang chua (toi da 5 giay)
powershell -NoProfile -WindowStyle Hidden -Command "$ok=$false; for($i=0;$i -lt 10;$i++){ if ([System.IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\OGK_Agent_IPC_v1') { $ok=$true; break }; Start-Sleep -Milliseconds 500 }; if(-not $ok){ exit 1 }"
if not errorlevel 1 goto :agent_ready

REM Neu Windows Service OGKAgent khong chay duoc (vd: loi 1053/DLL/Smart App Control duoi SYSTEM),
REM tu dong chuyen sang chay nen bang quyen Administrator (--console) de Agent van ket noi & loc DNS 53 day du
sc stop OGKAgent >nul 2>&1
powershell -NoProfile -WindowStyle Hidden -Command "try { Start-Process -FilePath '%VENV_PY%' -WorkingDirectory '%ROOT%\child-agent\src' -ArgumentList '.\main_service.py','--console' -RedirectStandardOutput '%ROOT%\agent_console.log' -RedirectStandardError '%ROOT%\agent_console_err.log' -WindowStyle Hidden -ErrorAction Stop } catch { $_.Exception.Message | Set-Content -LiteralPath '%ROOT%\agent_console_err.log' -Encoding UTF8 }"
powershell -NoProfile -WindowStyle Hidden -Command "$ok=$false; for($i=0;$i -lt 16;$i++){ if ([System.IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\OGK_Agent_IPC_v1') { $ok=$true; break }; Start-Sleep -Milliseconds 500 }; if(-not $ok){ exit 1 }"
if not errorlevel 1 goto :agent_ready

powershell -NoProfile -Command "Add-Type -AssemblyName PresentationFramework; $err = if ((Test-Path -LiteralPath '%ROOT%\agent_console_err.log') -and ((Get-Item -LiteralPath '%ROOT%\agent_console_err.log').Length -gt 0)) { (Get-Content -LiteralPath '%ROOT%\agent_console_err.log' -Tail 12) -join [Environment]::NewLine } elseif (Test-Path -LiteralPath '%ROOT%\agent_start.log') { (Get-Content -LiteralPath '%ROOT%\agent_start.log' -Tail 12) -join [Environment]::NewLine } else { 'Khong co log.' }; [System.Windows.MessageBox]::Show('Khong khoi dong duoc OGK-Agent (DNS 53 & IPC).' + [Environment]::NewLine + [Environment]::NewLine + $err + [Environment]::NewLine + [Environment]::NewLine + 'Xem chi tiet tai: %ROOT%\agent_console_err.log', 'Loi OGK-Agent')"
exit /b 1

:agent_ready
ipconfig /flushdns >nul 2>&1

set "PYTHONPATH=%ROOT%\child-agent\src"
powershell -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*tray_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath '%VENV_PYW%' -WorkingDirectory '%ROOT%\child-agent\src' -ArgumentList '.\tray_ui\tray_app.py'"
exit /b 0

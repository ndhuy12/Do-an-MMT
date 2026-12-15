@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -WindowStyle Hidden -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

set "VENV_PYW=%ROOT%\.venv\Scripts\pythonw.exe"
set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"

if not exist "%VENV_PY%" (
    powershell -Command "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show('Chua thay .venv. Vui long chay Setup-OGK.bat truoc!', 'OGK')"
    exit /b 1
)

powershell -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*uvicorn*app.main:app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
powershell -WindowStyle Hidden -Command "Start-Process -FilePath '%VENV_PY%' -WorkingDirectory '%ROOT%\backend-server\ogk-server' -ArgumentList '-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8443','--ssl-keyfile','certs\server.key','--ssl-certfile','certs\server.crt' -RedirectStandardOutput '%ROOT%\server.log' -RedirectStandardError '%ROOT%\server_err.log' -WindowStyle Hidden"

timeout /t 4 /nobreak >nul

"%VENV_PY%" "%ROOT%\pair_helper.py"

cd /d "%ROOT%\child-agent\src"
REM Cap nhat lai binPath cua service (ban cu tro vao .venv\pythonservice.exe thieu python3xx.dll -> khong chay)
"%VENV_PY%" .\main_service.py --startup manual update >nul 2>&1
if errorlevel 1 "%VENV_PY%" .\main_service.py --startup manual install
"%VENV_PY%" .\main_service.py restart --wait 10

REM OGKAgent da nhung san InfraEngine (DNS Proxy :53). Dung OGKAgentService de tranh 2 tien trinh cung chiem cong 53.
cd /d "%ROOT%\parent-app"
"%VENV_PY%" -m ogk_infra.windows_service stop >nul 2>&1
sc config OGKAgentService start= demand >nul 2>&1

ipconfig /flushdns >nul 2>&1

set "PYTHONPATH=%ROOT%\child-agent\src"
powershell -WindowStyle Hidden -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*tray_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
powershell -WindowStyle Hidden -Command "Start-Process -FilePath '%VENV_PYW%' -WorkingDirectory '%ROOT%\child-agent\src' -ArgumentList '.\tray_ui\tray_app.py'"
exit /b

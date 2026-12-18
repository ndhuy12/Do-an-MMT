@echo off
setlocal EnableExtensions

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "SELF_BAT=%~f0"

net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF_BAT -Verb RunAs"
    exit /b
)

echo [*] Go bo chan file tai ve tu Internet (Unblock-File)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath $env:ROOT -Recurse -Force -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue"

set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"
set "VENV_PYW=%ROOT%\.venv\Scripts\pythonw.exe"
set "TRAY_PY=%ROOT%\child-agent\src\tray_ui\tray_app.py"

echo [1/5] Kiem tra / tao moi truong ao (.venv)...
if exist "%VENV_PY%" (
    "%VENV_PY%" -c "import sys, tkinter" >nul 2>&1
    if errorlevel 1 (
        echo [!] Phat hien .venv cu hoac sao chep tu may khac, dang tao lai .venv moi...
        rmdir /s /q "%ROOT%\.venv" >nul 2>&1
    )
)

if exist "%VENV_PY%" goto :venv_ready

where uv >nul 2>&1
if not errorlevel 1 (
    uv venv --seed "%ROOT%\.venv"
    if exist "%VENV_PY%" goto :check_venv_tk
)

if exist "%USERPROFILE%\.local\bin\uv.exe" (
    "%USERPROFILE%\.local\bin\uv.exe" venv --seed "%ROOT%\.venv"
    if exist "%VENV_PY%" goto :check_venv_tk
)

where py >nul 2>&1
if not errorlevel 1 (
    py -3 -m venv "%ROOT%\.venv"
    if exist "%VENV_PY%" goto :check_venv_tk
)

where python >nul 2>&1
if not errorlevel 1 (
    python -m venv "%ROOT%\.venv"
    if exist "%VENV_PY%" goto :check_venv_tk
)

REM Tim Python trong cac thu muc cai dat pho bien tren Windows (ke ca khi quen tick Add to PATH)
powershell -NoProfile -ExecutionPolicy Bypass -Command "$venvDir = Join-Path $env:ROOT '.venv'; $pyOut = Join-Path $venvDir 'Scripts\python.exe'; $candidates = @(); $candidates += Get-ChildItem 'C:\Program Files\Python3*\python.exe' -ErrorAction SilentlyContinue; $candidates += Get-ChildItem 'C:\Users\*\AppData\Local\Programs\Python\Python3*\python.exe' -ErrorAction SilentlyContinue; $candidates += Get-ChildItem 'C:\Users\*\AppData\Roaming\uv\python\cpython-*\python.exe' -ErrorAction SilentlyContinue; foreach ($c in ($candidates | Sort-Object FullName -Descending)) { & $c.FullName -c 'import sys, venv, tkinter' 2>$null; if ($LASTEXITCODE -eq 0) { & $c.FullName -m venv $venvDir; if (Test-Path $pyOut) { break } } }"

:check_venv_tk
if not exist "%VENV_PY%" (
    echo [LOI] Khong tim thay Python 3.11+ hoac uv tren may nay de tao .venv!
    echo Vui long cai Python tu https://www.python.org/downloads/ va tick "Add python.exe to PATH".
    pause
    exit /b 1
)

"%VENV_PY%" -c "import sys" >nul 2>&1
if errorlevel 1 (
    echo [LOI] Moi truong .venv khong hop le tren may nay!
    pause
    exit /b 1
)

:venv_ready
if not exist "%VENV_PYW%" set "VENV_PYW=%VENV_PY%"

echo [2/5] Dang cai dat thu vien cho Server, Child-Agent va Infra...
set "SERVER_REQ=%ROOT%\backend-server\ogk-server\requirements.txt"
if not exist "%SERVER_REQ%" set "SERVER_REQ=%ROOT%\backend-server\requirements.txt"

set "PIP_OK=0"
where uv >nul 2>&1
if not errorlevel 1 (
    set "PIP_OK=1"
    if exist "%SERVER_REQ%" uv pip install --python "%VENV_PY%" -r "%SERVER_REQ%" || set "PIP_OK=0"
    if exist "%ROOT%\child-agent\requirements.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\child-agent\requirements.txt" || set "PIP_OK=0"
    if exist "%ROOT%\parent-app\requirements_tv1.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\parent-app\requirements_tv1.txt" || set "PIP_OK=0"
)

if "%PIP_OK%"=="0" (
    "%VENV_PY%" -m pip install --upgrade pip
    if exist "%SERVER_REQ%" (
        "%VENV_PY%" -m pip install -r "%SERVER_REQ%"
        if errorlevel 1 goto :err
    )
    if exist "%ROOT%\child-agent\requirements.txt" (
        "%VENV_PY%" -m pip install -r "%ROOT%\child-agent\requirements.txt"
        if errorlevel 1 goto :err
    )
    if exist "%ROOT%\parent-app\requirements_tv1.txt" (
        "%VENV_PY%" -m pip install -r "%ROOT%\parent-app\requirements_tv1.txt"
        if errorlevel 1 goto :err
    )
)

"%VENV_PY%" -c "import pystray, PIL, win32serviceutil, psutil, httpx, cryptography, websockets, tkinter" >nul 2>&1
if errorlevel 1 goto :err

if exist "%ROOT%\backend-server\ogk-server\scripts\gen_cert.py" (
    if not exist "%ROOT%\backend-server\ogk-server\certs\server.crt" (
        echo [*] Dang khoi tao chung chi TLS cuc bo cho OGK-Server...
        pushd "%ROOT%\backend-server\ogk-server"
        "%VENV_PY%" scripts\gen_cert.py
        popd
    )
)

echo [3/5] Dang khoi tao C:\ProgramData\OGK, token IPC va quyen truy cap cho Tray App...
REM Go bo service trung cong DNS 53 (neu co tu ban cu) de OGKAgent doc quyen quan ly
sc.exe stop OGKAgentService >nul 2>&1
sc.exe delete OGKAgentService >nul 2>&1

echo [4/5] Dang cai dat va khoi dong Windows Service OGKAgent (tu dong chay cung Windows)...
sc.exe stop OGKAgent >nul 2>&1
timeout /t 2 /nobreak >nul
pushd "%ROOT%\child-agent\src"
"%VENV_PY%" .\main_service.py --startup auto install
if errorlevel 1 (
    "%VENV_PY%" .\main_service.py --startup auto update
)
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000 >nul 2>&1
sc.exe failureflag OGKAgent 1 >nul 2>&1
"%VENV_PY%" .\main_service.py start >nul 2>&1
if errorlevel 1 sc.exe start OGKAgent >nul 2>&1
popd

echo [5/5] Dang ky Tray App tu dong chay nen khi dang nhap Windows va khoi chay ngay...
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v OGKTrayApp /t REG_SZ /d "\"%VENV_PYW%\" \"%TRAY_PY%\"" /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v OGKTrayApp /t REG_SZ /d "\"%VENV_PYW%\" \"%TRAY_PY%\"" /f >nul 2>&1
start "" "%VENV_PYW%" "%TRAY_PY%"

echo.
echo Cai dat hoan tat! Service OGKAgent va Tray App da duoc kich hoat.
echo Bay gio ban co the chay Start-OGK.bat de khoi dong Server va ghep doi thiet bi.
pause
exit /b 0

:err
echo.
echo [LOI] Qua trinh cai dat thu vien bi that bai! Vui long kiem tra ket noi mang va Python.
pause
exit /b 1

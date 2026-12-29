@echo off
title OGK - Cai dat he thong OpenGuard Kids

net session >nul 2>&1
if not errorlevel 1 goto :is_admin
echo Dang yeu cau quyen Administrator...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
if errorlevel 1 (
    echo [LOI] Khong xin duoc quyen Administrator.
    echo Hay bam chuot phai vao Setup-OGK.bat va chon "Run as administrator".
    pause
    exit /b 1
)
exit /b 0

:is_admin
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

REM Go co chan tai tu Internet (Mark-of-the-Web) cho cac tep kich ban goc
powershell -NoProfile -Command "Get-ChildItem -LiteralPath '%ROOT%' -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue" >nul 2>&1

REM Xoa log cu tranh hien thi nham log tu may tinh khac
del /f /q "%ROOT%\server.log" "%ROOT%\server_err.log" >nul 2>&1

echo [1/5] Dang kiem tra va tao moi truong ao (.venv)...
set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"

if not exist "%VENV_PY%" goto :create_venv
"%VENV_PY%" -c "import sys" >nul 2>&1
if not errorlevel 1 goto :venv_ready
echo [Luu y] Phat hien .venv bi hong hoac copy tu may tinh khac. Dang xoa va tao lai .venv moi...
rmdir /s /q "%ROOT%\.venv" >nul 2>&1

:create_venv
set "HAS_UV=0"
uv --version >nul 2>&1
if not errorlevel 1 set "HAS_UV=1"

set "SYS_PY="
py -3 -c "import sys" >nul 2>&1
if not errorlevel 1 set "SYS_PY=py -3"
if not defined SYS_PY (
    python -c "import sys" >nul 2>&1
    if not errorlevel 1 set "SYS_PY=python"
)

if "%HAS_UV%"=="1" goto :make_venv_uv
if defined SYS_PY goto :make_venv_py

echo.
echo [LOI] May tinh nay chua cai Python 3.11+ (hoac chua them Python vao PATH)!
echo       Hay cai Python tu https://www.python.org/downloads/
echo       (Nho tich o "Add python.exe to PATH" khi cai), sau do chay lai Setup-OGK.bat.
echo.
pause
exit /b 1

:make_venv_uv
uv venv --seed "%ROOT%\.venv"
if not errorlevel 1 goto :verify_venv
if not defined SYS_PY goto :venv_fail

:make_venv_py
%SYS_PY% -m venv "%ROOT%\.venv"

:verify_venv
if not exist "%VENV_PY%" goto :venv_fail
"%VENV_PY%" -c "import sys" >nul 2>&1
if errorlevel 1 goto :venv_fail
goto :venv_ready

:venv_fail
echo.
echo [LOI] Khong tao duoc moi truong ao .venv! Hay kiem tra lai ban cai Python tren may.
echo.
pause
exit /b 1

:venv_ready
set "HAS_UV=0"
uv --version >nul 2>&1
if not errorlevel 1 set "HAS_UV=1"

echo [2/5] Dang cai dat thu vien...
set "BACKEND_REQ=%ROOT%\backend-server\ogk-server\requirements.txt"
if exist "%BACKEND_REQ%" goto :req_ok
echo [LOI] Khong tim thay "%BACKEND_REQ%"
goto :err
:req_ok

if "%HAS_UV%"=="1" goto :install_uv

"%VENV_PY%" -m pip install --upgrade pip
"%VENV_PY%" -m pip install -r "%BACKEND_REQ%"
if errorlevel 1 goto :err
if exist "%ROOT%\child-agent\requirements.txt" "%VENV_PY%" -m pip install -r "%ROOT%\child-agent\requirements.txt"
if errorlevel 1 goto :err
if exist "%ROOT%\parent-app\requirements_tv1.txt" "%VENV_PY%" -m pip install -r "%ROOT%\parent-app\requirements_tv1.txt"
if errorlevel 1 goto :err
goto :after_install

:install_uv
uv pip install --python "%VENV_PY%" -r "%BACKEND_REQ%"
if errorlevel 1 goto :err
if exist "%ROOT%\child-agent\requirements.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\child-agent\requirements.txt"
if errorlevel 1 goto :err
if exist "%ROOT%\parent-app\requirements_tv1.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\parent-app\requirements_tv1.txt"
if errorlevel 1 goto :err

:after_install
REM Tu dong chuyen SQLAlchemy sang che do pure-Python neu Windows Smart App Control chan file .pyd cua Cython
"%VENV_PY%" -c "import sqlalchemy" >nul 2>&1
if not errorlevel 1 goto :sqlalchemy_ok
echo [Luu y] Phat hien Application Control chan Cython .pyd cua SQLAlchemy, dang chuyen sang pure-Python...
"%VENV_PY%" -c "import pathlib, sys; base = pathlib.Path(sys.prefix)/'Lib'/'site-packages'/'sqlalchemy'; [p.unlink() for p in base.rglob('*.pyd') if p.with_name(p.name.split('.')[0]+'.py').exists()]"
:sqlalchemy_ok

echo [3/5] Dang kiem tra chung chi TLS va du lieu demo cho OGK-Server...
cd /d "%ROOT%\backend-server\ogk-server"
if exist "certs\server.crt" goto :cert_ok
"%VENV_PY%" scripts\gen_cert.py
if errorlevel 1 goto :err
:cert_ok
"%VENV_PY%" scripts\seed_demo.py

echo [4/5] Dang cai dat Service OGKAgent (LocalSystem + SCM Recovery)...
cd /d "%ROOT%\child-agent\src"
"%VENV_PY%" .\main_service.py --startup auto install
if errorlevel 1 "%VENV_PY%" .\main_service.py --startup auto update
sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000 >nul 2>&1
sc failureflag OGKAgent 1 >nul 2>&1

echo [5/5] Vo hieu hoa Service OGKAgentService cu (tranh trung cong DNS 53 voi OGKAgent)...
REM OGKAgent (child-agent) da nhung san InfraEngine: DNS Proxy :53 + ProcessGuard + DNS Lock.
REM Chay them OGKAgentService se co 2 tien trinh cung bind 127.0.0.1:53 (SO_REUSEADDR) -> mat chan web.
sc query OGKAgentService >nul 2>&1
if errorlevel 1 goto :done
sc stop OGKAgentService >nul 2>&1
sc config OGKAgentService start= demand >nul 2>&1
sc failure OGKAgentService reset= 0 actions= "" >nul 2>&1

:done
echo.
echo Cai dat hoan tat! Bay gio ban co the chay Start-OGK.bat.
pause
exit /b 0

:err
echo.
echo [LOI] Qua trinh cai dat thu vien bi that bai!
pause
exit /b 1

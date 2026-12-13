@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

echo [1/4] Dang tao moi truong ao (.venv)...
if not exist "%ROOT%\.venv\Scripts\python.exe" (
    where uv >nul 2>&1
    if %errorlevel% equ 0 (
        uv venv --seed "%ROOT%\.venv"
    ) else (
        where py >nul 2>&1
        if %errorlevel% equ 0 (
            py -m venv "%ROOT%\.venv"
        ) else (
            python -m venv "%ROOT%\.venv"
        )
    )
)

set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"
if not exist "%VENV_PY%" (
    echo [LOI] Khong tim thay Python hoac uv de tao .venv!
    pause
    exit /b 1
)

echo [2/4] Dang cai dat thu vien...
where uv >nul 2>&1
if %errorlevel% equ 0 (
    if exist "%ROOT%\backend-server\requirements.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\backend-server\requirements.txt" || goto :err
    if exist "%ROOT%\child-agent\requirements.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\child-agent\requirements.txt" || goto :err
    if exist "%ROOT%\parent-app\requirements_tv1.txt" uv pip install --python "%VENV_PY%" -r "%ROOT%\parent-app\requirements_tv1.txt" || goto :err
) else (
    "%VENV_PY%" -m pip install --upgrade pip
    if exist "%ROOT%\backend-server\requirements.txt" "%VENV_PY%" -m pip install -r "%ROOT%\backend-server\requirements.txt" || goto :err
    if exist "%ROOT%\child-agent\requirements.txt" "%VENV_PY%" -m pip install -r "%ROOT%\child-agent\requirements.txt" || goto :err
    if exist "%ROOT%\parent-app\requirements_tv1.txt" "%VENV_PY%" -m pip install -r "%ROOT%\parent-app\requirements_tv1.txt" || goto :err
)

echo [3/4] Dang thiet lap ACL thu muc ProgramData\OGK va cai dat Service OGKAgent...
if not exist "C:\ProgramData\OGK" mkdir "C:\ProgramData\OGK"
icacls "C:\ProgramData\OGK" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-11:(X)" >nul 2>&1
"%VENV_PY%" -c "import shutil, sys, pathlib; bp=pathlib.Path(sys.base_prefix); vp=pathlib.Path(sys.prefix); [shutil.copy2(p, vp/p.name) for p in list(bp.glob('python*.dll')) + list((vp/'Lib'/'site-packages'/'pywin32_system32').glob('*.dll'))]"
cd /d "%ROOT%\child-agent\src"
"%VENV_PY%" .\main_service.py --startup auto install
sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000
sc failureflag OGKAgent 1 >nul 2>&1

echo [4/4] Dang cai dat Service OGKAgentService (che do thu cong)...
cd /d "%ROOT%\parent-app"
"%VENV_PY%" -m ogk_infra.windows_service --startup manual install

echo.
echo Cai dat hoan tat! Bay gio ban co the chay Start-OGK.bat.
pause
exit /b 0

:err
echo.
echo [LOI] Qua trinh cai dat thu vien bi that bai!
pause
exit /b 1
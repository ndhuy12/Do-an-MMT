@echo off
REM Chay bang quyen Administrator (Run as Administrator)
.venv\Scripts\python.exe -m ogk_infra.windows_service stop
.venv\Scripts\python.exe -m ogk_infra.windows_service remove
echo Da go bo OGKAgentService va khoi phuc DNS.
pause

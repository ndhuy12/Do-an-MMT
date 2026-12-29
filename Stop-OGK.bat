@echo off
title OGK - Tat App & Khoi Phuc Mang

:: Tu dong xin quyen Administrator neu chua chay bang Admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Dang yeu cau quyen Administrator...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ========================================================
echo   DANG TAT HE THONG OGK VA KHOI PHUC CAU HINH MANG...
echo ========================================================
echo.

echo [1/5] Dang dung dich vu nen OGK (giai phong cong 53)...
powershell -NoProfile -Command "Get-Service OGKAgent, OGKAgentService -ErrorAction SilentlyContinue | Stop-Service -Force -ErrorAction SilentlyContinue"
sc stop OGKAgent >nul 2>&1
sc stop OGKAgentService >nul 2>&1

echo [2/5] Dang tat Tray UI, Server va cac tien trinh OGK...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -match 'python|uvicorn') -and ($_.CommandLine -match 'ogk|tray_app|main_service|backend-server|parent-app|child-agent|uvicorn') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"

echo [3/5] Dang dat lai DNS ve tu dong (DHCP) cho card mang...
powershell -NoProfile -Command "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }"
powershell -NoProfile -Command "Get-DnsClientServerAddress | Where-Object { ($_.ServerAddresses -contains '127.0.0.1') -or ($_.ServerAddresses -contains '::1') } | Select-Object -ExpandProperty InterfaceIndex -Unique | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_ -ResetServerAddresses -ErrorAction SilentlyContinue }"

echo [4/5] Dang go chan DoH tren trinh duyet va tuong lua DoT/DoH...
reg delete "HKLM\SOFTWARE\Policies\Google\Chrome" /v DnsOverHttpsMode /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v DnsOverHttpsMode /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Policies\BraveSoftware\Brave" /v DnsOverHttpsMode /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /f >nul 2>&1
netsh advfirewall firewall delete rule name="OGK_Block_DoT_853" >nul 2>&1
netsh advfirewall firewall delete rule name="OGK_Block_DoH_IPs" >nul 2>&1

echo [5/5] Dang xoa DNS Cache va kiem tra ket noi...
ipconfig /flushdns >nul 2>&1

echo.
echo ---------------- KET QUA KIEM TRA ----------------
powershell -NoProfile -Command "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue).ServerAddresses -join ', '; Write-Host ('Card mang: ' + $_.Name + ' | DNS hien tai: ' + $dns) }"
powershell -NoProfile -Command "$p53 = Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue; if ($p53) { Write-Host 'CANH BAO: Cong 53 van dang mo boi PID:' ($p53.OwningProcess -join ', ') } else { Write-Host 'Cong 53: Da giai phong sach.' }"
echo --------------------------------------------------
echo.
echo Hoan tat! Neu trinh duyet van bao chan trang cu, hay dong han trinh duyet va mo lai.
pause
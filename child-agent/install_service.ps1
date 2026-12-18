#Requires -RunAsAdministrator
param(
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$ServiceName = "OGKAgent"
$DataDir     = Join-Path ($env:PROGRAMDATA, "C:\ProgramData" | Where-Object { $_ } | Select-Object -First 1) "OGK"
$TokenFile   = Join-Path $DataDir "ipc_token.txt"
$ScriptRoot  = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot    = Split-Path -Parent $ScriptRoot
$ServicePy   = Join-Path $ScriptRoot "src\main_service.py"
$TrayPy      = Join-Path $ScriptRoot "src\tray_ui\tray_app.py"

$PythonExe = Join-Path $ScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
}
$PythonwExe = Join-Path (Split-Path -Parent $PythonExe) "pythonw.exe"
if (-not (Test-Path $PythonwExe)) {
    $PythonwExe = $PythonExe
}

$RunRegPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"

if ($Uninstall) {
    Write-Host "[*] Dang dung va go cai dat Windows Service '$ServiceName'..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    if (Test-Path $PythonExe) {
        & $PythonExe $ServicePy remove
    } else {
        sc.exe delete $ServiceName | Out-Null
    }
    Remove-ItemProperty -Path $RunRegPath -Name "OGKTrayApp" -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*tray_app.py*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host "[+] Da go cai dat Service '$ServiceName' va Tray App Startup." -ForegroundColor Green
    exit 0
}

if (-not (Test-Path $PythonExe)) {
    throw "Khong tim thay moi truong .venv tai '$PythonExe'. Hay chay Setup-OGK.bat truoc."
}

Write-Host "[1/6] Tao thu muc du lieu va khoa Windows ACL (chi SYSTEM & Administrators duoc ghi)..." -ForegroundColor Cyan
if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}

# Tat ke thua ACL (/inheritance:r) va chi cap Full Control cho SYSTEM (S-1-5-18) va Administrators (S-1-5-32-544)
icacls $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

Write-Host "[2/6] Sinh token IPC cuc bo va thiet lap quyen chi doc (Read-Only) cho Authenticated Users..." -ForegroundColor Cyan
if (-not (Test-Path $TokenFile)) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $tokenHex = ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLower()
    Set-Content -Path $TokenFile -Value $tokenHex -NoNewline -Encoding ASCII
}

# Cho phep user duyet qua thu muc DataDir (Traverse) nhung khong duoc liet ke/sua file DB
icacls $DataDir /grant "*S-1-5-11:(X)" | Out-Null
# Rieng file ipc_token.txt cho phep Authenticated Users CHI DOC (R) de Tray UI ket noi Named Pipe
icacls $TokenFile /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-11:R" | Out-Null

Write-Host "[3/6] Cai dat / cap nhat OGKAgent Windows Service (chay duoi LocalSystem, tu dong khoi dong)..." -ForegroundColor Cyan
Stop-Service -Name "OGKAgentService" -Force -ErrorAction SilentlyContinue
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    & $PythonExe $ServicePy --startup auto update
} else {
    & $PythonExe $ServicePy --startup auto install
}

Write-Host "[4/6] Cau hinh Service Recovery Options cua SCM (tu khoi dong lai sau 5s neu bi kill)..." -ForegroundColor Cyan
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

Write-Host "[5/6] Dang ky Tray App tu dong chay khi khoi dong Windows va bat ngay..." -ForegroundColor Cyan
$TrayCmd = "`"$PythonwExe`" `"$TrayPy`""
Set-ItemProperty -Path $RunRegPath -Name "OGKTrayApp" -Value $TrayCmd
Start-Process -FilePath $PythonwExe -ArgumentList "`"$TrayPy`"" -WorkingDirectory (Join-Path $ScriptRoot "src")

Write-Host "[6/6] Khoi dong Service va kiem tra ket qua..." -ForegroundColor Cyan
Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Host "`n--- KIEM TRA TRANG THAI SERVICE ---" -ForegroundColor Green
Get-Service -Name $ServiceName | Format-Table Name, Status, StartType -AutoSize

Write-Host "--- KIEM TRA WINDOWS ACL CUA $DataDir ---" -ForegroundColor Green
icacls $DataDir

Write-Host "--- KIEM TRA WINDOWS ACL CUA $TokenFile ---" -ForegroundColor Green
icacls $TokenFile

#Requires -RunAsAdministrator
param(
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$ServiceName = "OGKAgent"
$DataDir     = "C:\ProgramData\OGK"
$TokenFile   = Join-Path $DataDir "ipc_token.txt"
$ScriptRoot  = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServicePy   = Join-Path $ScriptRoot "src\main_service.py"
$PythonExe = Join-Path $ScriptRoot ".venv\Scripts\python.exe"

if ($Uninstall) {
    Write-Host "[*] Dang dung va go cai dat Windows Service '$ServiceName'..." -ForegroundColor Yellow
    sc.exe stop $ServiceName | Out-Null
    Start-Sleep -Seconds 2
    & $PythonExe $ServicePy remove
    Write-Host "[+] Da go cai dat Service '$ServiceName'." -ForegroundColor Green
    exit 0
}

Write-Host "[1/5] Tao thu muc du lieu va khoa Windows ACL (chi SYSTEM & Administrators duoc ghi)..." -ForegroundColor Cyan
if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}

# Tat ke thua ACL (/inheritance:r) va chi cap Full Control cho SYSTEM (S-1-5-18) va Administrators (S-1-5-32-544)
icacls $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

Write-Host "[2/5] Sinh token IPC cuc bo va thiet lap quyen chi doc (Read-Only) cho Authenticated Users..." -ForegroundColor Cyan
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

Write-Host "[3/5] Cai dat OGKAgent Windows Service (chay duoi LocalSystem, tu dong khoi dong)..." -ForegroundColor Cyan
& $PythonExe $ServicePy --startup auto install

Write-Host "[4/5] Cau hinh Service Recovery Options cua SCM (tu khoi dong lai sau 5s neu bi kill)..." -ForegroundColor Cyan
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

Write-Host "[5/5] Khoi dong Service va kiem tra ket qua..." -ForegroundColor Cyan
sc.exe start $ServiceName | Out-Null
Start-Sleep -Seconds 2

Write-Host "`n--- KIEM TRA TRANG THAI SERVICE ---" -ForegroundColor Green
Get-Service -Name $ServiceName | Format-Table Name, Status, StartType -AutoSize

Write-Host "--- KIEM TRA WINDOWS ACL CUA $DataDir ---" -ForegroundColor Green
icacls $DataDir

Write-Host "--- KIEM TRA WINDOWS ACL CUA $TokenFile ---" -ForegroundColor Green
icacls $TokenFile
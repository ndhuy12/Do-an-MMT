param(
    [Parameter(Mandatory = $true)]
    [string]$RepoRoot
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$DownloadsDir = Join-Path $env:USERPROFILE "Downloads"
$OutDir       = Join-Path $DownloadsDir "NOP_DO_AN_OPENGUARD_KIDS"
$OverleafDir  = Join-Path $DownloadsDir "OVERLEAF_UPLOAD_SAN"
$OverleafZip  = Join-Path $DownloadsDir "OVERLEAF_UPLOAD_SAN.zip"

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  GOM THU MUC NOP DO AN OPENGUARD KIDS + GOI OVERLEAF SAN SANG" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Don thu muc dich cu neu co
foreach ($d in @($OutDir, $OverleafDir)) {
    if (Test-Path -LiteralPath $d) {
        Remove-Item -LiteralPath $d -Recurse -Force
    }
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}
if (Test-Path -LiteralPath $OverleafZip) {
    Remove-Item -LiteralPath $OverleafZip -Force
}

# Ham copy cay thu muc sach (loai bo .venv, __pycache__, .pytest_cache, db/log/key tam)
function Copy-CleanTree {
    param(
        [string]$Source,
        [string]$Dest,
        [string[]]$ExcludeDirs = @(".venv", "venv", "__pycache__", ".pytest_cache", ".git", "node_modules"),
        [string[]]$ExcludeFiles = @("*.pyc", "*.pyo", "*.log", "*.db", "*.db-wal", "*.db-shm", ".session_secret", ".master_key", "server.key", "agent_config.json")
    )
    if (-not (Test-Path -LiteralPath $Source)) { return }
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null

    Get-ChildItem -LiteralPath $Source -Force | ForEach-Object {
        if ($_.PSIsContainer) {
            if ($ExcludeDirs -contains $_.Name) { return }
            Copy-CleanTree -Source $_.FullName -Dest (Join-Path $Dest $_.Name) -ExcludeDirs $ExcludeDirs -ExcludeFiles $ExcludeFiles
        } else {
            $skip = $false
            foreach ($pat in $ExcludeFiles) {
                if ($_.Name -like $pat) { $skip = $true; break }
            }
            if (-not $skip) {
                Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $Dest $_.Name) -Force
            }
        }
    }
}

# Ham chuyen anh sang PNG chuan cho Overleaf
function Save-AsPng {
    param([string]$SrcPath, [string]$DstPng)
    New-Item -ItemType Directory -Path (Split-Path -Parent $DstPng) -Force | Out-Null
    try {
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        $img = [System.Drawing.Image]::FromFile($SrcPath)
        try {
            $img.Save($DstPng, [System.Drawing.Imaging.ImageFormat]::Png)
        } finally {
            $img.Dispose()
        }
    } catch {
        Copy-Item -LiteralPath $SrcPath -Destination $DstPng -Force
    }
}

# Ham tim thu muc anh theo tu khoa (wireshrak/wireshark, tested)
function Find-ScreenshotFolders {
    param([string[]]$Patterns)
    $parent1 = Split-Path -Parent $RepoRoot
    $searchRoots = @($RepoRoot, $parent1, $DownloadsDir, (Join-Path $env:USERPROFILE "Desktop"), (Join-Path $env:USERPROFILE "Pictures")) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
        Select-Object -Unique

    $found = @()
    foreach ($sr in $searchRoots) {
        Get-ChildItem -LiteralPath $sr -Directory -Depth 2 -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.FullName -like "$OutDir*" -or $_.FullName -like "$OverleafDir*" -or $_.FullName -like "*\.venv*") {
                return
            }
            foreach ($p in $Patterns) {
                if ($_.Name -like $p) {
                    $found += $_.FullName
                    break
                }
            }
        }
    }
    return ($found | Select-Object -Unique)
}

Write-Host "[1/5] Dang sao chep ma nguon va kich ban van hanh sach..." -ForegroundColor Yellow

$rootFiles = @(
    "README.md",
    ".gitignore",
    "Setup-OGK.bat",
    "Start-OGK.bat",
    "Start-Server-LAN.bat",
    "Start-Child-Agent.bat",
    "Stop-OGK.bat",
    "Uninstall-OGK.bat",
    "lan_helper.py",
    "ogk_dialogs.py",
    "pair_helper.py",
    "uninstall_helper.py",
    "run_all_tests.py"
)
foreach ($f in $rootFiles) {
    $src = Join-Path $RepoRoot $f
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $OutDir $f) -Force
    }
}

Copy-CleanTree -Source (Join-Path $RepoRoot "backend-server") -Dest (Join-Path $OutDir "backend-server")
Copy-CleanTree -Source (Join-Path $RepoRoot "child-agent")    -Dest (Join-Path $OutDir "child-agent")
Copy-CleanTree -Source (Join-Path $RepoRoot "parent-app")     -Dest (Join-Path $OutDir "parent-app")
Copy-CleanTree -Source (Join-Path $RepoRoot "tests")          -Dest (Join-Path $OutDir "tests")

Write-Host "[2/5] Dang sao chep tai lieu /docs va so do kien truc..." -ForegroundColor Yellow

$outDocs    = Join-Path $OutDir "docs"
$outDiag    = Join-Path $outDocs "diagrams_png"
$outImages  = Join-Path $outDocs "images"
$outTestImg = Join-Path $OutDir "tests\screenshots"
$outDemo    = Join-Path $OutDir "demo"

foreach ($d in @($outDocs, $outDiag, $outImages, $outTestImg, $outDemo)) {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}

$docFiles = @(
    "PRIVACY.md",
    "THREATMODEL.md",
    "AI_USAGE.md",
    "BaoCaoKyThuatMang.md",
    "BaoCao_OGK.tex",
    "BaoCaoKyThuatMang.tex",
    "domain_categories.csv",
    "test_dataset_60.csv",
    "BaoCao.docx",
    "BaoCaoKyThuatMang.pdf"
)
foreach ($f in $docFiles) {
    $src = Join-Path $RepoRoot "docs\$f"
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $outDocs $f) -Force
    }
}

$srcDiag = Join-Path $RepoRoot "backend-server\ogk-server\docs\diagrams_png"
if (Test-Path -LiteralPath $srcDiag) {
    Copy-Item -Path (Join-Path $srcDiag "*.png") -Destination $outDiag -Force -ErrorAction SilentlyContinue
}

Write-Host "[3/5] Dang tim va gom anh trong thu muc wireshrak / tested..." -ForegroundColor Yellow

$imgExts = @(".png", ".jpg", ".jpeg", ".bmp", ".webp")
$wsFolders   = Find-ScreenshotFolders -Patterns @("*wiresh*", "*wiresrk*")
$testFolders = Find-ScreenshotFolders -Patterns @("*tested*", "*test_result*", "*ketqua_test*")

$wsImgs = @()
foreach ($wf in $wsFolders) {
    Write-Host "      -> Tim thay thu muc Wireshark: $wf" -ForegroundColor Green
    $wsSub = Join-Path $outImages "wireshark"
    New-Item -ItemType Directory -Path $wsSub -Force | Out-Null
    Get-ChildItem -LiteralPath $wf -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $imgExts -contains $_.Extension.ToLower() } | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $wsSub $_.Name) -Force
        $wsImgs += $_
    }
}

$testImgs = @()
foreach ($tf in $testFolders) {
    Write-Host "      -> Tim thay thu muc Tested   : $tf" -ForegroundColor Green
    $testSub = Join-Path $outImages "tested"
    New-Item -ItemType Directory -Path $testSub -Force | Out-Null
    Get-ChildItem -LiteralPath $tf -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $imgExts -contains $_.Extension.ToLower() } | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $testSub $_.Name) -Force
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $outTestImg $_.Name) -Force
        $testImgs += $_
    }
}

# Chuan hoa anh dai dien cho LaTeX (images/wireshark_dns.png va images/test_results.png)
if ($wsImgs.Count -gt 0) {
    $bestWs = $wsImgs | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    Save-AsPng -SrcPath $bestWs.FullName -DstPng (Join-Path $outImages "wireshark_dns.png")
    Write-Host "      -> Da chon anh Wireshark chinh cho LaTeX: $($bestWs.Name) => docs\images\wireshark_dns.png" -ForegroundColor Cyan
} else {
    Write-Host "      [Luu y] Chua tim thay anh trong thu muc wireshrak/wireshark. Ban hay chep thu cong vao docs\images\wireshark_dns.png" -ForegroundColor DarkYellow
}

if ($testImgs.Count -gt 0) {
    $bestTest = $testImgs | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    Save-AsPng -SrcPath $bestTest.FullName -DstPng (Join-Path $outImages "test_results.png")
    Write-Host "      -> Da chon anh Test chinh cho LaTeX     : $($bestTest.Name) => docs\images\test_results.png" -ForegroundColor Cyan
} else {
    Write-Host "      [Luu y] Chua tim thay anh trong thu muc tested. Ban hay chep thu cong vao docs\images\test_results.png" -ForegroundColor DarkYellow
}

# Tao tep nhac nho trong thu muc demo/
@"
Dat tep video demo 5-7 phut (co phu de hoac thuyet minh tieng Viet) vao thu muc nay voi ten:
    video.mp4

Sau khi dat video.mp4 xong, ban co the xoa tep nhac nho nay truoc khi nen nop thay.
"@ | Set-Content -LiteralPath (Join-Path $outDemo "DAT_VIDEO_DEMO_TAI_DAY.txt") -Encoding UTF8

Write-Host "[4/5] Dang tao goi OVERLEAF_UPLOAD_SAN.zip (keo tha len Overleaf la chay ngay)..." -ForegroundColor Yellow

$ovDiag = Join-Path $OverleafDir "diagrams_png"
$ovImg  = Join-Path $OverleafDir "images"
New-Item -ItemType Directory -Path $ovDiag -Force | Out-Null
New-Item -ItemType Directory -Path $ovImg  -Force | Out-Null

Copy-Item -LiteralPath (Join-Path $RepoRoot "docs\BaoCao_OGK.tex")        -Destination (Join-Path $OverleafDir "BaoCao_OGK.tex") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "docs\BaoCaoKyThuatMang.tex") -Destination (Join-Path $OverleafDir "BaoCaoKyThuatMang.tex") -Force

if (Test-Path -LiteralPath $outDiag) {
    Copy-Item -Path (Join-Path $outDiag "*.png") -Destination $ovDiag -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath (Join-Path $outImages "wireshark_dns.png")) {
    Copy-Item -LiteralPath (Join-Path $outImages "wireshark_dns.png") -Destination (Join-Path $ovImg "wireshark_dns.png") -Force
}
if (Test-Path -LiteralPath (Join-Path $outImages "test_results.png")) {
    Copy-Item -LiteralPath (Join-Path $outImages "test_results.png") -Destination (Join-Path $ovImg "test_results.png") -Force
}
if (Test-Path -LiteralPath (Join-Path $outImages "wireshark")) {
    Copy-CleanTree -Source (Join-Path $outImages "wireshark") -Dest (Join-Path $ovImg "wireshark")
}
if (Test-Path -LiteralPath (Join-Path $outImages "tested")) {
    Copy-CleanTree -Source (Join-Path $outImages "tested") -Dest (Join-Path $ovImg "tested")
}
$testUnitPng = Join-Path $RepoRoot "child-agent\test_unit.png"
if (Test-Path -LiteralPath $testUnitPng) {
    Copy-Item -LiteralPath $testUnitPng -Destination (Join-Path $OverleafDir "test_unit.png") -Force
}

# Tim logo truong 1.Logo chinh.png neu co tren may
$logoCandidates = @(
    (Join-Path $RepoRoot "1.Logo chinh.png"),
    (Join-Path $RepoRoot "docs\1.Logo chinh.png"),
    (Join-Path (Split-Path -Parent $RepoRoot) "1.Logo chinh.png"),
    (Join-Path $DownloadsDir "1.Logo chinh.png"),
    (Join-Path (Join-Path $env:USERPROFILE "Desktop") "1.Logo chinh.png")
)
$logoFound = $false
foreach ($lc in $logoCandidates) {
    if (Test-Path -LiteralPath $lc) {
        Copy-Item -LiteralPath $lc -Destination (Join-Path $OverleafDir "1.Logo chinh.png") -Force
        Write-Host "      -> Da tu dong gom logo truong: $lc" -ForegroundColor Green
        $logoFound = $true
        break
    }
}
if (-not $logoFound) {
    Write-Host "      [Luu y] Khong thay tep '1.Logo chinh.png' trong may. Nho giu/tai anh logo truong len Overleaf nhe!" -ForegroundColor DarkYellow
}

Compress-Archive -Path (Join-Path $OverleafDir "*") -DestinationPath $OverleafZip -Force

Write-Host "[5/5] Hoan tat!" -ForegroundColor Green
Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  1. THU MUC NOP THAY SACH DEP:" -ForegroundColor White
Write-Host "     $OutDir" -ForegroundColor Green
Write-Host ""
Write-Host "  2. GOI UPLOAD LEN OVERLEAF (co san .tex + so do + anh Wireshark/Test):" -ForegroundColor White
Write-Host "     $OverleafZip" -ForegroundColor Green
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Viec cuoi cung cua ban:" -ForegroundColor Yellow
Write-Host "  - Upload OVERLEAF_UPLOAD_SAN.zip len Overleaf -> dien ten/MSSV:"
Write-Host "      * Bien dich BaoCao_OGK.tex -> Export sang Word -> luu vao NOP_DO_AN_OPENGUARD_KIDS\docs\BaoCao.docx"
Write-Host "      * Bien dich BaoCaoKyThuatMang.tex -> Tai PDF -> luu vao NOP_DO_AN_OPENGUARD_KIDS\docs\BaoCaoKyThuatMang.pdf"
Write-Host "  - Dat video demo vao NOP_DO_AN_OPENGUARD_KIDS\demo\video.mp4"
Write-Host "  - Nen thu muc NOP_DO_AN_OPENGUARD_KIDS thanh file .zip nop thay!"

Start-Process explorer.exe $OutDir
exit 0

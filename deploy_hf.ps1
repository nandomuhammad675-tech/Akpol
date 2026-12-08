# Script Deploy Otomatis SCAMGUARD ke Hugging Face Spaces (dengan Git LFS)
param(
    [string]$SpaceUser = "vern170907",
    [string]$SpaceName = "scamguard-akpol"
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TokenFile = Join-Path $env:USERPROFILE ".scamguard_hf_token"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   SCAMGUARD v2.5 -> DEPLOY KE HUGGING FACE SPACES" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Target Space : https://huggingface.co/spaces/$SpaceUser/$SpaceName"
Write-Host ""

$Token = ""
if (Test-Path $TokenFile) {
    $Saved = (Get-Content $TokenFile -Raw).Trim()
    if ($Saved.StartsWith("hf_")) {
        try {
            $CheckSaved = Invoke-RestMethod -Uri "https://huggingface.co/api/whoami-v2" -Headers @{ Authorization = "Bearer $Saved" } -TimeoutSec 8
            if ($CheckSaved.name -eq $SpaceUser) {
                $Token = $Saved
                Write-Host "[OK] Menggunakan token tersimpan milik akun: $($CheckSaved.name)" -ForegroundColor Green
            }
        } catch {
            $StatusCode = 0
            try { $StatusCode = [int]$_.Exception.Response.StatusCode } catch {}
            if ($StatusCode -eq 401 -or $StatusCode -eq 403) {
                Remove-Item $TokenFile -Force -ErrorAction SilentlyContinue
            } else {
                $Token = $Saved
                Write-Host "[OK] Menggunakan token tersimpan (lewati cek cepat)." -ForegroundColor Yellow
            }
        }
    }
}

if (-not $Token) {
    Write-Host "Buat token WRITE (sekali ini saja, akan disimpan otomatis di PC kamu):" -ForegroundColor Yellow
    Write-Host "  https://huggingface.co/settings/tokens" -ForegroundColor Yellow
    $Token = (Read-Host "Tempel Hugging Face Write Token (hf_...)").Trim()

    if (-not $Token -or -not $Token.StartsWith("hf_")) {
        Write-Host "[ERROR] Token tidak valid (harus diawali hf_...)." -ForegroundColor Red
        exit 1
    }

    try {
        $Who = Invoke-RestMethod -Uri "https://huggingface.co/api/whoami-v2" -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 10
        Write-Host "[OK] Token terverifikasi milik akun: $($Who.name)" -ForegroundColor Green
        if ($Who.name -ne $SpaceUser) {
            Write-Host "[ERROR] Token ini milik akun '$($Who.name)', sedangkan Space milik '$SpaceUser'!" -ForegroundColor Red
            Write-Host "        Login dulu ke akun '$SpaceUser' di Hugging Face lalu buat token Write baru." -ForegroundColor Yellow
            exit 1
        }
        if ($Who.auth -and $Who.auth.accessToken -and $Who.auth.accessToken.role -eq "read") {
            Write-Host "[ERROR] Token ini bertipe READ, bukan WRITE! Buat token baru dengan tab WRITE." -ForegroundColor Red
            exit 1
        }
        Set-Content -Path $TokenFile -Value $Token -NoNewline
        Write-Host "[OK] Token disimpan lokal di $TokenFile (aman, di luar folder Git)." -ForegroundColor Cyan
    } catch {
        Write-Host "[ERROR] Token DITOLAK oleh Hugging Face (sudah dihapus / salah salin)." -ForegroundColor Red
        Write-Host "        Buat token Write baru di https://huggingface.co/settings/tokens lalu jalankan ulang." -ForegroundColor Yellow
        exit 1
    }
}

$TmpDir = Join-Path $env:TEMP ("hf_scamguard_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$PlainRepoUrl = "https://huggingface.co/spaces/${SpaceUser}/${SpaceName}"
$BasicBytes = [System.Text.Encoding]::UTF8.GetBytes("${SpaceUser}:${Token}")
$BasicAuth = [Convert]::ToBase64String($BasicBytes)
$AuthHeader = "Authorization: Basic $BasicAuth"

try {
    Write-Host "`n[1/5] Mengkloning Space Hugging Face..." -ForegroundColor Green
    git -c "http.https://huggingface.co/.extraHeader=$AuthHeader" -c "credential.helper=" clone $PlainRepoUrl $TmpDir
    if ($LASTEXITCODE -ne 0) { throw "Gagal clone Space." }

    Push-Location $TmpDir
    try {
        $ReadmePath = Join-Path $TmpDir "README.md"
        $Utf8NoBom = New-Object System.Text.UTF8Encoding $false
        $OrigReadme = ""
        if (Test-Path $ReadmePath) {
            $OrigReadme = [System.IO.File]::ReadAllText($ReadmePath, [System.Text.Encoding]::UTF8)
        }
        $YamlHeader = ""
        if ($OrigReadme -match '(?s)^---\r?\n.*?\r?\n---') {
            $YamlHeader = $Matches[0]
            if ($YamlHeader -notmatch 'app_file:') {
                $YamlHeader = $YamlHeader -replace '\r?\n---$', "`napp_file: app.py`n---"
            }
        } else {
            $YamlHeader = "---`ntitle: SCAMGUARD AI`ncolorFrom: blue`ncolorTo: green`nsdk: gradio`napp_file: app.py`n---"
        }

        Write-Host "[2/5] Menyiapkan Git LFS untuk model AI (url_model.pt)..." -ForegroundColor Green
        git lfs install --local | Out-Null
        git lfs track "*.pt" | Out-Null

        Write-Host "[3/5] Menyalin file aplikasi, backend AI, & threat feeds..." -ForegroundColor Green
        # Bersihkan folder tujuan dulu agar Copy-Item menimpa bersih (tidak bikin app\app)
        foreach ($sub in @("app", "assets", "backend")) {
            $p = Join-Path $TmpDir $sub
            if (Test-Path $p) { Remove-Item $p -Recurse -Force }
        }

        Copy-Item (Join-Path $ProjectDir "app.py") -Destination $TmpDir -Force
        Copy-Item (Join-Path $ProjectDir "requirements.txt") -Destination $TmpDir -Force
        Copy-Item (Join-Path $ProjectDir "index.html") -Destination $TmpDir -Force
        Copy-Item (Join-Path $ProjectDir "app") -Destination $TmpDir -Recurse -Force
        Copy-Item (Join-Path $ProjectDir "assets") -Destination $TmpDir -Recurse -Force

        $DstBackend = Join-Path $TmpDir "backend"
        New-Item -ItemType Directory -Force $DstBackend | Out-Null
        Get-ChildItem (Join-Path $ProjectDir "backend") -File -Filter "*.py" | ForEach-Object {
            Copy-Item $_.FullName -Destination $DstBackend -Force
        }
        Copy-Item (Join-Path $ProjectDir "backend\requirements.txt") -Destination $DstBackend -Force

        $DstModel = Join-Path $DstBackend "models\url_model"
        New-Item -ItemType Directory -Force $DstModel | Out-Null
        Copy-Item (Join-Path $ProjectDir "backend\models\url_model\*") -Destination $DstModel -Force

        $DstSources = Join-Path $TmpDir "training\data\source\raw\sources"
        New-Item -ItemType Directory -Force $DstSources | Out-Null
        Copy-Item (Join-Path $ProjectDir "training\data\source\raw\sources\gambling_blocklist_raw.txt") -Destination $DstSources -Force
        Copy-Item (Join-Path $ProjectDir "training\data\source\raw\sources\openphish_200_candidates.csv") -Destination $DstSources -Force

        $ReadmeBody = "`n`n# SCAMGUARD v2.5 - Multi-Layer AI and LLM Link Shield`n`nPlatform deteksi phishing, judi online, malware APK, dan penipuan pada tautan apa pun - dikembangkan oleh Tim Akpoll, Politeknik Negeri Jember.`n"
        [System.IO.File]::WriteAllText($ReadmePath, ($YamlHeader + $ReadmeBody), $Utf8NoBom)

        Write-Host "[4/5] Commit & upload ke Hugging Face (termasuk Git LFS)..." -ForegroundColor Green
        git add -A
        $Status = git status --porcelain
        if ($Status) {
            git commit -m "deploy: SCAMGUARD v2.5 update"
            git -c "http.https://huggingface.co/.extraHeader=$AuthHeader" -c "credential.helper=" push origin main
            if ($LASTEXITCODE -ne 0) { throw "Gagal push ke Hugging Face." }
        } else {
            Write-Host "[INFO] Semua file di Hugging Face sudah versi terbaru." -ForegroundColor Yellow
        }
    } finally {
        Pop-Location
    }

    Write-Host "`n[5/5] SUKSES!! SCAMGUARD sedang diperbarui otomatis di Hugging Face." -ForegroundColor Green
    Write-Host ""
    Write-Host "Buka halaman Space (pantau log build ~1 menit):" -ForegroundColor Cyan
    Write-Host "  https://huggingface.co/spaces/$SpaceUser/$SpaceName"
    Write-Host ""
    Write-Host "LINK PERMANEN LANGSUNG (Fullscreen Website):" -ForegroundColor Green
    Write-Host "  https://$($SpaceUser.ToLower())-$($SpaceName.ToLower()).hf.space" -ForegroundColor White
    Write-Host ""
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

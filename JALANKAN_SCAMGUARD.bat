@echo off
title SCAMGUARD AI - Launcher Instan
color 0B
cd /d "%~dp0"

echo ============================================================
echo        SCAMGUARD v2 - LAUNCHER INSTAN (AI + UI)
echo ============================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python tidak ditemukan di PATH.
    echo Silakan install Python 3.10+ terlebih dahulu.
    pause
    exit /b 1
)

if not exist "backend\models\url_model\url_model.pt" (
    echo [INFO] Model AI URL belum ditemukan. Melatih otomatis dulu...
    python training\build_datasets.py --gambling-sample 1200
    python training\train_url_model.py --epochs 35
    echo.
)

echo [1/2] Menyalakan server SCAMGUARD di http://127.0.0.1:8000 ...
echo [2/2] Browser akan terbuka otomatis setelah AI siap.
echo       (Biarkan jendela ini tetap terbuka selama memakai SCAMGUARD)
echo.

start "" /b powershell -NoProfile -WindowStyle Hidden -Command "for($i=0;$i -lt 45;$i++){try{Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2 | Out-Null; Start-Process 'http://127.0.0.1:8000'; break}catch{Start-Sleep -Seconds 1}}"

cd /d "%~dp0backend"
python -m uvicorn main:app --host 127.0.0.1 --port 8000

echo.
echo Server berhenti. Tekan tombol apa saja untuk menutup...
pause >nul

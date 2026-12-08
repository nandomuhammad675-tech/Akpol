@echo off
title SCAMGUARD AI - Latih Ulang Model
color 0A
cd /d "%~dp0"

echo ============================================================
echo        SCAMGUARD v2 - LATIH ULANG MODEL AI
echo ============================================================
echo.

echo [1/2] Membangun dataset bersih...
python training\build_datasets.py --gambling-sample 1200
if errorlevel 1 (
    echo [ERROR] Gagal membangun dataset.
    pause
    exit /b 1
)

echo.
echo [2/2] Melatih model AI URL (UrlNet)...
python training\train_url_model.py --epochs 35
if errorlevel 1 (
    echo [ERROR] Gagal melatih model.
    pause
    exit /b 1
)

echo.
echo [SELESAI] Model AI terbaru siap digunakan!
pause

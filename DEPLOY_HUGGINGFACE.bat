@echo off
title SCAMGUARD - Deploy Permanen ke Hugging Face Spaces
color 0E
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0deploy_hf.ps1"
echo.
pause

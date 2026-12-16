@echo off
setlocal
title AvyVM - One-Click Fresh Windows Setup
cd /d "%~dp0"

if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup-AvyVM.ps1"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup-AvyVM.ps1" -IsoPath "%~1"
)

echo.
pause

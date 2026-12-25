@echo off
title ZeroLeak - Emergency restore
set "SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
set "SCRIPT=%~dp0emergency_restore.ps1"
if not exist "%SCRIPT%" set "SCRIPT=%~dp0tools\emergency_restore.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
pause

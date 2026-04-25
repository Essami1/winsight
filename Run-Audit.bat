@echo off
REM Double-click to run the audit. Bypasses execution policy for this session only.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-WindowsAudit.ps1"
echo.
pause

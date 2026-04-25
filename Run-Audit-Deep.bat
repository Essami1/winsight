@echo off
REM Deep audit: includes everything in the default run plus opt-in slow checks
REM (network connectivity test, browser extensions, USB/PCI inventory,
REM ChkDsk/NTFS history, WinSxS/Temp sizing, etc). Takes ~1-3 minutes.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-WindowsAudit.ps1" -Deep
echo.
pause

@echo off
REM Re-launches itself elevated so BitLocker / TPM / full Defender state are captured.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','%~dp0Invoke-WindowsAudit.ps1' -Verb RunAs"

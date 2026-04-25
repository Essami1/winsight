@echo off
REM Deep audit, elevated. Captures everything (BitLocker, TPM, full Defender,
REM boot timings, ChkDsk results, DISM CheckHealth, shadow copies, Defender
REM exclusions list). Takes ~2-3 minutes. UAC prompts on launch.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','%~dp0Invoke-WindowsAudit.ps1','-Deep' -Verb RunAs"

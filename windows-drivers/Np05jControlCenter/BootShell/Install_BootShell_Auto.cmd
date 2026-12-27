@echo off
setlocal
REM One-click launcher for NP05J Autonomous INTSTEERING BootShell Guard (Mode=Lock / INTSTEERMODE=4)
REM Pass "-Mode Zero" to set INTSTEERMODE=0 instead, or "-OfflineWindowsDir E:\Windows -EspDrive S:" for WinPE.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0BootShell_NP05J_IntSteering.ps1" %*
exit /b %ERRORLEVEL%

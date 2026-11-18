@echo off
rem Portal System - AV Toolkit : install, or update an existing install in place.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
echo.
pause

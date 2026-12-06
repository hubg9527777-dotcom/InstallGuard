@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "ROOT=%ProgramFiles%\InstallGuard-Unified-v062-Trial"
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 goto need_admin
call "%~dp0Repair-Existing.bat"
exit /b %errorlevel%
:need_admin
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35Y+z6ZSuIFJlY292ZXIuYmF077yM6YCJ5oup4oCc5Lul566h55CG5ZGY6Lqr5Lu96L+Q6KGM4oCd44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 1

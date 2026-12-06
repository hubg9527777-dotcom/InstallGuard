@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Check-Console.ps1"
set "RC=%errorlevel%"
echo See console-diagnostic.txt and console-sample.txt.
if not "%RC%"=="0" echo Diagnostic exited with code %RC%.
pause >nul
exit /b %RC%

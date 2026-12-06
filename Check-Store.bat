@echo off
chcp 65001 >nul
cd /d "%~dp0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Store-Policy-Preview.ps1"
if errorlevel 1 (
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5qOA5p+l5aSx6LSl77yM6K+356Gu6K6k566h55CG5ZGY5p2D6ZmQ44CC
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
  pause >nul
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 0

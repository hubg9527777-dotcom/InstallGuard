@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "ROOT=%ProgramFiles%\InstallGuard-Unified-v062-Trial"
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 goto need_admin
if exist "%ROOT%\" goto repair
call "%~dp0Check-Only.bat" --quiet
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5pyq5Y+R546w5pys57O75YiX5oGi5aSN55uu5b2V44CC6K+35p+l55yL5Y+q6K+75oql5ZGK56Gu6K6k5piv5ZCm5LuN5pyJ5YW25LuW54mI5pys5q6L55WZ44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 1
:repair
call "%~dp0Repair-Existing.bat"
exit /b %errorlevel%
:need_admin
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35Y+z6ZSuIFVuaW5zdGFsbC5iYXTvvIzpgInmi6nigJzku6XnrqHnkIblkZjouqvku73ov5DooYzigJ3jgII=
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 1

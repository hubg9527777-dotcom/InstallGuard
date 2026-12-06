@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35YWI5YGc5q2iIEluc3RhbGxHdWFyZCDkv53miqTlubbmuIXnkIbvvIzlho3nlJ/miJDlj5HluIPljIXjgILmraTmk43kvZzkuI3kvJrlvIDlkK/kv53miqTjgII=
if exist "%ProgramFiles%\InstallGuard-Unified-v062-Trial\pending" goto fail
call "%~dp0Build-All.bat"
if errorlevel 1 goto fail
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-Release.ps1"
if errorlevel 1 goto fail
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5Y+R5biD5YyF5bey55Sf5oiQ77yM6K+35p+l55yLIGRpc3Qg5paH5Lu25aS544CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 0
:fail
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5Y+R5biD5YyF5pyq55Sf5oiQ44CC6K+35qOA5p+l5L+d5oqk54q25oCB44CBYnVpbGQtbG9nLnR4dCDmiJbkuIrmlrnplJnor6/mj5DnpLrjgII=
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 1

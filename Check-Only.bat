@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "ROOT=%ProgramFiles%\InstallGuard-Unified-v062-Trial"
set "SYS=%SystemRoot%\System32"
set "LOG=%CD%\recovery-diagnostic.txt"
"%SYS%\fltmc.exe" >nul 2>&1
if errorlevel 1 goto need_admin
(
 echo [InstallGuard recovery diagnostics - read only]
 echo DATE=%date% %time%
 echo [Installed recovery directory - names only]
 dir /a "%ROOT%"
 echo [Core install directory - names only]
 dir /a "%ProgramFiles%\InstallGuard"
 echo [Core data directory - names only]
 dir /a "%ProgramData%\InstallGuard"
 echo [Known services]
 "%SYS%\sc.exe" query gpsvc
 "%SYS%\sc.exe" query InstallGuard
 "%SYS%\sc.exe" query AppIDSvc
 "%SYS%\sc.exe" query AppLockerFltr
 "%SYS%\sc.exe" query AppID
 echo [Policy converter task]
 "%SYS%\schtasks.exe" /Query /TN "\Microsoft\Windows\AppID\PolicyConverter" /V /FO LIST
 echo [Converted policy files - names only]
 dir /a "%SYS%\AppLocker"
 echo [Known tasks]
 "%SYS%\schtasks.exe" /Query /TN "InstallGuard-Unified-v062-Rollback"
 "%SYS%\schtasks.exe" /Query /TN "InstallGuard-Unified-v077-Tray"
 "%SYS%\schtasks.exe" /Query /TN "InstallGuard-Unified-v068-MaintenanceEnd"
 echo [AppLocker EXE rule collection]
 "%SYS%\reg.exe" query "HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Exe" /v EnforcementMode /reg:64
 "%SYS%\reg.exe" query "HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Exe" /reg:64
 echo [Legacy SRP default level]
 "%SYS%\reg.exe" query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers" /v DefaultLevel /reg:64
 echo [Recent blocked EXE events - paths may be present]
 "%SYS%\wevtutil.exe" qe "Microsoft-Windows-AppLocker/EXE and DLL" /q:"*[System[(EventID=8004)]]" /rd:true /c:5 /f:text
 echo [Recent Group Policy events - may contain device or domain names]
 "%SYS%\wevtutil.exe" qe "Microsoft-Windows-GroupPolicy/Operational" /rd:true /c:25 /f:text
 echo [Done - no policies changed]
)>"%LOG%" 2>&1
if not exist "%LOG%" goto write_failed
if /i "%~1"=="--quiet" exit /b 0
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5Y+q6K+75qOA5p+l5a6M5oiQ77yM6K+35Y+R6YCB5b2T5YmN55uu5b2VIHJlY292ZXJ5LWRpYWdub3N0aWMudHh044CC5oql5ZGK5Y+v6IO95YyF5ZCr5pys5py66Lev5b6E44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 0
:need_admin
if /i "%~1"=="--quiet" exit /b 1
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35Y+z6ZSuIENoZWNrLU9ubHkuYmF077yM6YCJ5oup4oCc5Lul566h55CG5ZGY6Lqr5Lu96L+Q6KGM4oCd44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
pause >nul
exit /b 1
:write_failed
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5peg5rOV5YaZ5YWl5qOA5p+l5oql5ZGK77yM6K+35bCG5Y6L57yp5YyF6Kej5Y6L5Yiw5Y+v5YaZ5paH5Lu25aS55ZCO6YeN6K+V44CC
if /i not "%~1"=="--quiet" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if /i not "%~1"=="--quiet" pause >nul
exit /b 1

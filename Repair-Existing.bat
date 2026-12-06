@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "SYS=%SystemRoot%\System32"
set "ROOT=%ProgramFiles%\InstallGuard-Unified-v062-Trial"
set "LOG=%CD%\repair-build-log.txt"
"%SYS%\fltmc.exe" >nul 2>&1
if errorlevel 1 goto need_admin
if not exist "%ROOT%\" goto no_root
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" goto failed
set "WORK=%ProgramFiles%\InstallGuard-Recovery-v074-%RANDOM%-%RANDOM%-%RANDOM%"
if exist "%WORK%" goto failed
md "%WORK%" >"%LOG%" 2>&1
if errorlevel 1 goto failed
"%SYS%\icacls.exe" "%WORK%" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F >>"%LOG%" 2>&1
if errorlevel 1 goto cleanup_failed
rem Build only recovery executables under the protected directory. Do not enable policies or run a probe from Desktop.
"%CSC%" /nologo /langversion:5 /codepage:65001 /target:exe /platform:anycpu /out:"%WORK%\InstallGuard.exe" /r:System.ServiceProcess.dll /r:System.Security.dll /r:System.Core.dll /r:System.Xml.dll /r:System.Xml.Linq.dll /r:System.Runtime.Serialization.dll /r:System.Web.Extensions.dll src\ExtensionInventory.cs src\Common.cs src\Totp.cs src\Auth.cs src\Policy.cs src\OwnedPolicy.cs src\Launcher.cs src\PipeServer.cs src\Service.cs src\Maintenance.cs src\Commands.cs src\SelfTest.cs src\Program.cs src\Shared.cs src\UiLogic.cs src\CrxFormat.cs src\UpdateCheck.cs src\VersionInfo.cs >>"%LOG%" 2>&1
if errorlevel 1 goto cleanup_failed
"%CSC%" /nologo /langversion:5 /codepage:65001 /target:winexe /platform:x64 /win32manifest:src\admin.manifest /win32icon:assets\protected.ico /resource:assets\protected.ico,IG.shield.protected /resource:assets\maintenance.ico,IG.shield.maintenance /resource:assets\warning.ico,IG.shield.warning /out:"%WORK%\IGUnified.exe" /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Xml.Linq.dll /r:System.Xml.dll /r:System.ServiceProcess.dll /r:System.Security.dll /r:System.Runtime.Serialization.dll /r:System.Web.Extensions.dll src\ExtensionInventory.cs src\Unified.cs src\ChineseDialog.cs src\MsiRelay.cs src\MsiRoute.cs src\Common.cs src\Shared.cs src\Totp.cs src\UpdateCheck.cs src\VersionInfo.cs >>"%LOG%" 2>&1
if errorlevel 1 goto cleanup_failed
start "" /wait "%WORK%\IGUnified.exe" --repair-existing
set "RC=%errorlevel%"
echo REPAIR_EXIT=%RC%>>"%LOG%"
if not "%RC%"=="0" goto cleanup_failed
call :clean_work
if errorlevel 1 goto failed
 "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oGi5aSN5bel5YW35omn6KGM5oiQ5Yqf44CC6K+35YWz6Zet5pen566h55CG56qX5Y+j77yM6YeN5paw5omT5byA5rWP6KeI5Zmo5bm25qOA5p+lIEVYRS9NU0kg5a6J6KOF5piv5ZCm5q2j5bi444CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 0
:cleanup_failed
call :clean_work
:failed
call "%~dp0Check-Only.bat" --quiet
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oGi5aSN5pyq56Gu6K6k44CC5Y6f5oGi5aSN6K6w5b2V5LiN5bqU5omL5Yqo5Yig6Zmk44CC6K+35Y+R6YCBIHJlcGFpci1idWlsZC1sb2cudHh044CBcmVjb3ZlcnktZGlhZ25vc3RpYy50eHQg5ZKM5qGM6Z2i5oql5ZGK44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 1
:clean_work
if not defined WORK exit /b 0
if exist "%WORK%\InstallGuard.exe" del /q "%WORK%\InstallGuard.exe" >>"%LOG%" 2>&1
if exist "%WORK%\IGUnified.exe" del /q "%WORK%\IGUnified.exe" >>"%LOG%" 2>&1
rd "%WORK%" >>"%LOG%" 2>&1
if exist "%WORK%\" exit /b 1
exit /b 0
:need_admin
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35Y+z6ZSuIFJlcGFpci1FeGlzdGluZy5iYXTvvIzpgInmi6nigJzku6XnrqHnkIblkZjouqvku73ov5DooYzigJ3jgII=
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 1
:no_root
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5pyq5Y+R546w5pys57O75YiX5oGi5aSN55uu5b2V44CC5LiN6KaB5omL5Yqo5riF56m657O757uf562W55Wl77yM6K+35YWI6L+Q6KGMIENoZWNrLU9ubHkuYmF044CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 1

@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
if exist bin\release-ready.txt del /q bin\release-ready.txt
if exist bin\release-ready.txt goto build_failed
call "%~dp0build-core.bat" >build-log.txt 2>&1
if errorlevel 1 goto build_failed
(
  echo [Runtime inventory]
  "%SystemRoot%\System32\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber /reg:64
  "%SystemRoot%\System32\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v UBR /reg:64
  "%SystemRoot%\System32\reg.exe" query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release /reg:64
  "%SystemRoot%\System32\reg.exe" query "HKCU\Software\Google\Chrome\BLBeacon" /v version
  "%SystemRoot%\System32\reg.exe" query "HKCU\Software\Microsoft\Edge\BLBeacon" /v version
) >>build-log.txt 2>&1
echo [STEP=CORE_SELFTEST] >>build-log.txt 2>&1
bin\InstallGuard.exe selftest >>build-log.txt 2>&1
set "RC=%errorlevel%"
echo CORE_SELFTEST_EXIT=%RC% >>build-log.txt
if not "%RC%"=="0" goto build_failed
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" goto build_failed
echo [STEP=COMPILE_IGPROBE] >>build-log.txt
"%CSC%" /nologo /langversion:5 /codepage:65001 /target:exe /platform:x64 /out:bin\IGProbe.exe src\Probe.cs src\VersionInfo.cs >>build-log.txt 2>&1
if errorlevel 1 goto build_failed
echo [STEP=COMPILE_IGUNIFIED] >>build-log.txt
"%CSC%" /nologo /langversion:5 /codepage:65001 /target:winexe /platform:x64 /win32manifest:src\admin.manifest /win32icon:assets\protected.ico /resource:assets\protected.ico,IG.shield.protected /resource:assets\maintenance.ico,IG.shield.maintenance /resource:assets\warning.ico,IG.shield.warning /out:bin\IGUnified.exe /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Xml.Linq.dll /r:System.Xml.dll /r:System.ServiceProcess.dll /r:System.Security.dll /r:System.Runtime.Serialization.dll /r:System.Web.Extensions.dll src\ExtensionInventory.cs src\Unified.cs src\ChineseDialog.cs src\MsiRelay.cs src\MsiRoute.cs src\Common.cs src\Shared.cs src\Totp.cs src\UpdateCheck.cs src\VersionInfo.cs >>build-log.txt 2>&1
if errorlevel 1 goto build_failed
echo [STEP=COMPILE_IGMSIENTRY] >>build-log.txt
"%CSC%" /nologo /langversion:5 /codepage:65001 /target:winexe /platform:x64 /win32manifest:src\msi-entry.manifest /out:bin\IGMsiEntry.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll src\MsiEntry.cs src\ChineseDialog.cs src\MsiRelay.cs src\VersionInfo.cs /r:System.Core.dll /r:System.Security.dll >>build-log.txt 2>&1
if errorlevel 1 goto build_failed
echo [STEP=MSI_RELAY_INPUT_SELFTEST] >>build-log.txt 2>&1
start "" /wait "%CD%\bin\IGMsiEntry.exe" --relay-selftest
if errorlevel 1 goto build_failed
echo [STEP=COMPILE_START_UI] >>build-log.txt
"%CSC%" /nologo /langversion:5 /codepage:65001 /target:winexe /platform:x64 /win32manifest:src\admin.manifest /win32icon:assets\protected.ico /out:bin\Start-InstallGuard.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll src\StartUi.cs src\ChineseDialog.cs src\VersionInfo.cs >>build-log.txt 2>&1
if errorlevel 1 goto build_failed
>bin\release-ready.txt echo 1.0.0
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 57yW6K+R5Y+K5qC45b+D6Ieq5rWL6YCa6L+H44CC
exit /b 0
:build_failed
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 57yW6K+R5oiW6Ieq5rWL5aSx6LSl77yM6K+35p+l55yLIGJ1aWxkLWxvZy50eHTjgII=
exit /b 1

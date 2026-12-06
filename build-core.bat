@echo off
chcp 65001 >nul
REM Builds InstallGuard with the C# compiler that ships with Windows (.NET Framework 4.x). No SDK needed.
REM NOTE: that compiler only supports C# 5 -> no string interpolation, no ?. , no expression-bodied members.
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
rem Requires .NET Framework 4.7.2 or newer (PBKDF2-HMAC-SHA256).
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5pyq5om+5YiwIEMjIOe8luivkeWZqO+8jOivt+ajgOafpSBXaW5kb3dzIOiHquW4piAuTkVUIEZyYW1ld29yayA0LnjjgII=
  exit /b 1
)
if not exist bin mkdir bin
if exist bin\InstallGuard.exe del /q bin\InstallGuard.exe
if exist bin\InstallGuardClient.exe del /q bin\InstallGuardClient.exe

"%CSC%" /nologo /langversion:5 /codepage:65001 /target:exe /platform:anycpu /out:bin\InstallGuard.exe ^
  /r:System.ServiceProcess.dll /r:System.Security.dll /r:System.Core.dll /r:System.Xml.dll /r:System.Xml.Linq.dll /r:System.Runtime.Serialization.dll /r:System.Web.Extensions.dll ^
  src\ExtensionInventory.cs src\Common.cs src\Totp.cs src\Auth.cs src\Policy.cs src\OwnedPolicy.cs src\Launcher.cs src\PipeServer.cs ^
  src\Service.cs src\Maintenance.cs src\Commands.cs src\SelfTest.cs src\Program.cs src\Shared.cs src\UiLogic.cs src\CrxFormat.cs src\UpdateCheck.cs src\VersionInfo.cs
if errorlevel 1 exit /b 1

"%CSC%" /nologo /langversion:5 /codepage:65001 /target:winexe /platform:anycpu /out:bin\InstallGuardClient.exe ^
  /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll /r:System.Security.dll /r:System.IO.Compression.dll ^
  src\ClientProgram.cs src\ChineseDialog.cs src\Shared.cs src\UiLogic.cs src\CrxFormat.cs src\VersionInfo.cs
if errorlevel 1 exit /b 1

echo.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5qC45b+D56iL5bqP5Y+K5o6I5p2D55WM6Z2i57yW6K+R5oiQ5Yqf44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 57yW6K+R5a6M5oiQ77yM6K+35oyJ5Lit5paH5rWL6K+V6K+05piO57un57ut44CC
exit /b 0

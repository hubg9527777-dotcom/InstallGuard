@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "ROOT=%ProgramFiles%\InstallGuard-Unified-v062-Trial"
set "RECOVERY=%ROOT%\IGUnified.exe"
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 goto need_admin
if exist "%ROOT%\pending" if exist "%ROOT%\tray-task.xml" if exist "%RECOVERY%" if /i not "%~1"=="--uninstall" goto resume_ui
if exist "%ROOT%\pending" goto recover
if exist "%ROOT%\exe.pending" goto uncertain
if exist "%ROOT%\exe.ready" goto uncertain
if exist "%ROOT%\browser.pending" goto uncertain
if exist "%ROOT%\msi-route.pending" goto uncertain
if exist "%ROOT%\converter-before.txt" goto uncertain
if exist "%ROOT%\restore-audit.xml" goto uncertain
rem Build and start only from a fresh protected Program Files workspace.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Start-Protected.ps1" "%~1"
if errorlevel 1 goto fail
exit /b 0
:resume_ui
start "" "%RECOVERY%" --open-ui
exit /b 0
:recover
 "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5Y+R546w5LiK5qyh5L+d5oqk5bCa5pyq5oGi5aSN44CC5L2/55So5pys54mI54us56uL5oGi5aSN5bel5YW377yM5LiN6L+Q6KGM5pen54mI5oGi5aSN5Luj56CB44CC
 call "%~dp0Repair-Existing.bat"
 if errorlevel 1 exit /b 1
 if defined IG_GUI_LAUNCH echo IG_GUI_RECOVERED=1
 "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oGi5aSN5oiQ5Yqf44CC6K+36YeN5paw5omT5byA5pys5bel5YW344CC
 "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
 if not defined IG_GUI_LAUNCH pause >nul
 exit /b 0
:uncertain
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5Y+R546w5pyq56Gu6K6k55qE5pen5L+d5oqk6K6w5b2V5oiW5oGi5aSN5aSx6LSl77yM5YGc5q2i5ZCv5Yqo44CC6K+35L+d55WZ5oGi5aSN5paH5Lu244CC
call "%~dp0Check-Only.bat" --quiet
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35Y+R6YCB5pys55uu5b2VIHJlY292ZXJ5LWRpYWdub3N0aWMudHh0IOWSjOahjOmdouaKpeWRiuOAgg==
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 1
:need_admin
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35YWz6Zet56qX5Y+j77yM5Y+z6ZSu5pys5paH5Lu277yM6YCJ5oup4oCc5Lul566h55CG5ZGY6Lqr5Lu96L+Q6KGM4oCd44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5b+F6aG75Zyo5qOA5p+l5Y+X5L+d5oqk55qE5oGi5aSN55uu5b2V5LmL5YmN5Y+W5b6X566h55CG5ZGY5p2D6ZmQ44CC
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 1
:selftest_failed
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5qC45b+D5bey57yW6K+R77yM5L2G6Ieq5rWL56iL5bqP5peg5rOV5q2j5bi45omn6KGM44CC5LiN5piv57yW6K+R5oiQ5Yqf5bCx562J5LqO5L+d5oqk5q2j5bi444CC
call "%~dp0Check-Only.bat" --quiet
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 6K+35Y+R6YCBIGJ1aWxkLWxvZy50eHQg5ZKMIHJlY292ZXJ5LWRpYWdub3N0aWMudHh044CC5LiN6KaB5Yig6Zmk562W55Wl5oiW5oGi5aSN5paH5Lu244CC
if exist build-log.txt type build-log.txt
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 1
:fail
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 57yW6K+R5oiW5ZCv5Yqo5aSx6LSl77yM6K+35Y+R6YCB5LiK5pa56K+K5pat55uu5b2V5Lit55qEIGJ1aWxkLWxvZy50eHTjgII=
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Console-Text.ps1" -MessageBase64 5oyJ5Lu75oSP6ZSu57un57ut4oCm
if not defined IG_GUI_LAUNCH pause >nul
exit /b 1

@echo off
setlocal
cd /d "%~dp0"
call "%~dp0Run-InstallGuard.bat"
exit /b %errorlevel%

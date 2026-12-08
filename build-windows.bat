@echo off
rem Double-click this file to build CryptoLab on Windows (no Visual Studio needed).
rem The result is dist\CryptoLab.exe. Extra options are passed to scripts\build-windows.ps1,
rem e.g.  build-windows.bat -Run   or   build-windows.bat -Msvc
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build-windows.ps1" %*
set "CRYPTOLAB_EXIT=%ERRORLEVEL%"
pause
exit /b %CRYPTOLAB_EXIT%

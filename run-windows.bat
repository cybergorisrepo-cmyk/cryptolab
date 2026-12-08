@echo off
rem Double-click this file to build CryptoLab (if needed) and start it.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build-windows.ps1" -Run %*
set "CRYPTOLAB_EXIT=%ERRORLEVEL%"
pause
exit /b %CRYPTOLAB_EXIT%

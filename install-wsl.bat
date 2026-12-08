@echo off
title CryptoLab - install via WSL
REM Builds CryptoLab inside WSL so Smart App Control can stay ON.
where wsl >nul 2>&1 || (echo WSL is not installed. Run "wsl --install" in an admin terminal, reboot, then run this again. & pause & exit /b 1)
wsl -l -q >nul 2>&1 || (echo No Linux distro found. Run "wsl --install -d Ubuntu", reboot, then run this again. & pause & exit /b 1)
echo ==^> Installing Linux build packages (as WSL root, no password needed)
wsl -u root -- bash -c "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential pkg-config git curl libxkbcommon-dev libgl1-mesa-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libwayland-dev libxkbcommon-x11-0 mesa-utils" || (echo Package install failed. & pause & exit /b 1)
wsl --cd "%~dp0" -- bash scripts/install-wsl.sh > "%~dp0install-wsl.log" 2>&1
if errorlevel 1 (echo Build failed - see install-wsl.log & type "%~dp0install-wsl.log" & pause & exit /b 1)
type "%~dp0install-wsl.log"
echo.
echo CryptoLab is installed. Start it with run-wsl.bat
call "%~dp0run-wsl.bat"

@echo off
REM Starts CryptoLab built by install-wsl.bat. Window opens on your Windows desktop (WSLg).
start "" /min wsl -- bash -lc "cd ~/CryptoLab && ./target/release/cryptolab-app || LIBGL_ALWAYS_SOFTWARE=1 ./target/release/cryptolab-app"

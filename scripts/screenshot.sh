#!/usr/bin/env bash
# Render one CryptoLab tab headlessly (Linux, needs Xvfb + ImageMagick) and save a PNG.
# Usage: scripts/screenshot.sh <tab> <out.png> [binary]
#   tabs (all 9): nt notebook cipher emu hash bench ec lattice threat
#   optional env: CRYPTOLAB_SECTION=modular|primes|gcd|modpow|dlog|rsa|dh  (Number Theory section)
#                 CRYPTOLAB_EC_MODE=finite|keys                            (Elliptic Curve mode)
#                 CRYPTOLAB_EMU_MODE=bench|reference|attack|ai             (Emulator view)
#                 CRYPTOLAB_HASH_MODE=collisions|passwords                 (Hash & Password Lab view)
#                 SHOT_ARGS="--light"   extra app arguments, e.g. --light / --dark for the theme
#                 SHOT_WAIT=seconds to wait before capturing (default 6)
# Example: SHOT_ARGS=--light CRYPTOLAB_EMU_MODE=attack scripts/screenshot.sh emu docs/screenshots/emu-attack.png
set -euo pipefail
TAB=$1; OUT=$2; BIN=${3:-target/release/cryptolab-app}
export LIBGL_ALWAYS_SOFTWARE=1 CRYPTOLAB_NO_PERSIST=1
D=$((90 + RANDOM % 400))
Xvfb ":$D" -screen 0 1280x820x24 >/dev/null 2>&1 & XP=$!
sleep 1
DISPLAY=":$D" "$BIN" --tab "$TAB" ${SHOT_ARGS:-} >/dev/null 2>&1 & AP=$!
sleep "${SHOT_WAIT:-6}"
DISPLAY=":$D" import -window root "$OUT"
kill "$AP" "$XP" 2>/dev/null || true
echo "saved $OUT"

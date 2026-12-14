#!/usr/bin/env bash
# Package CryptoLab for Linux as a single double-clickable file: dist/CryptoLab-Linux.AppImage.
#
# Usage:  scripts/package-appimage.sh APPIMAGETOOL [BINARY]
#   APPIMAGETOOL  path to appimagetool (https://github.com/AppImage/appimagetool)
#   BINARY        the compiled cryptolab-app (default: target/release/cryptolab-app)
#
# The AppImage runs on most 64-bit Linux desktops without installing anything: download it, allow it to
# run (right-click > Properties > Allow executing, or chmod +x), double-click.
set -euo pipefail

cd "$(dirname "$0")/.."
TOOL=${1:?usage: scripts/package-appimage.sh APPIMAGETOOL [BINARY]}
BIN=${2:-target/release/cryptolab-app}
[ -x "$BIN" ] || { echo "ERROR: $BIN not found - build it first (cargo build --release -p cryptolab-app)." >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
APPDIR="$WORK/CryptoLab.AppDir"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/512x512/apps"
install -m 755 "$BIN" "$APPDIR/usr/bin/cryptolab"
install -m 644 packaging/linux/cryptolab.desktop "$APPDIR/cryptolab.desktop"
install -m 644 packaging/linux/cryptolab.desktop "$APPDIR/usr/share/applications/cryptolab.desktop"
install -m 644 packaging/linux/cryptolab.png "$APPDIR/cryptolab.png"
install -m 644 packaging/linux/cryptolab.png "$APPDIR/usr/share/icons/hicolor/512x512/apps/cryptolab.png"
ln -s cryptolab.png "$APPDIR/.DirIcon"
cat > "$APPDIR/AppRun" <<'RUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/cryptolab" "$@"
RUN
chmod 755 "$APPDIR/AppRun"

mkdir -p dist
ARCH=x86_64 "$TOOL" --no-appstream "$APPDIR" dist/CryptoLab-Linux.AppImage
echo "Created dist/CryptoLab-Linux.AppImage"

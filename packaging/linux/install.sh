#!/usr/bin/env bash
# Optional: add CryptoLab to your app menu (just for you, no sudo needed).
#   ./install.sh             install into ~/.local
#   ./install.sh --uninstall remove it again (your saved work is kept)
set -euo pipefail
cd "$(dirname "$0")"
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN_DIR="$HOME/.local/bin"
if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$BIN_DIR/cryptolab" "$PREFIX/applications/cryptolab.desktop" "$PREFIX/icons/hicolor/256x256/apps/cryptolab.png"
  echo "CryptoLab was removed from your app menu."
  exit 0
fi
mkdir -p "$BIN_DIR" "$PREFIX/applications" "$PREFIX/icons/hicolor/256x256/apps"
install -m 755 cryptolab "$BIN_DIR/cryptolab"
install -m 644 cryptolab.png "$PREFIX/icons/hicolor/256x256/apps/cryptolab.png"
sed "s|^Exec=cryptolab|Exec=$BIN_DIR/cryptolab|" cryptolab.desktop > "$PREFIX/applications/cryptolab.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$PREFIX/applications" >/dev/null 2>&1 || true
echo "Done! Open CryptoLab from your app menu, or run: $BIN_DIR/cryptolab"

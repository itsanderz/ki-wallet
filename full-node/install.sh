#!/bin/sh
# Ki Wallet installer: Linux, macOS, and Windows through WSL.
#   sh install.sh            installs to ~/kindelia-wallet
#   KIWALLET_HOME=DIR sh install.sh
# It copies the wallet, builds the official kindelia client from source,
# and makes a `kiwallet` launcher (plus a desktop shortcut on WSL).
set -e
SRC=$(cd "$(dirname "$0")" && pwd)
DEST=${KIWALLET_HOME:-$HOME/kindelia-wallet}
say() { printf '\033[1m%s\033[0m\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || MISSING="$MISSING $1"; }

MISSING=""
need python3; need git; need cc
if [ -n "$MISSING" ]; then
  echo "Missing:$MISSING"
  if command -v apt-get >/dev/null 2>&1; then
    echo "Install them with:  sudo apt-get install -y python3 git build-essential"
  elif [ "$(uname)" = Darwin ]; then
    echo "Install them with:  xcode-select --install"
  fi
  exit 1
fi
python3 -c 'import sys, hashlib; assert sys.version_info >= (3, 8); hashlib.scrypt' \
  || { echo "Ki Wallet needs Python 3.8+ with OpenSSL (hashlib.scrypt)."; exit 1; }

say "Installing Ki Wallet to $DEST"
mkdir -p "$DEST/bin"
if [ "$SRC" != "$DEST" ]; then
  for f in kiwallet.py wallet.html qrcodegen.py bip39-english.txt README.md install.sh "Ki Wallet.bat"; do
    [ -f "$SRC/$f" ] && cp "$SRC/$f" "$DEST/"
  done
fi

say "Building the kindelia client (github.com/kindelia/kindelia)"
if [ -d "$DEST/kindelia-src/.git" ]; then
  git -C "$DEST/kindelia-src" pull -q --ff-only
else
  git clone -q https://github.com/kindelia/kindelia "$DEST/kindelia-src"
fi
cc -O2 -o "$DEST/bin/kindelia" "$DEST/kindelia-src/clang/kindelia.c" -lpthread
echo "  built $DEST/bin/kindelia ($(git -C "$DEST/kindelia-src" log -1 --format=%h))"

cat > "$DEST/kiwallet" <<LAUNCH
#!/bin/sh
exec python3 "$DEST/kiwallet.py" --kindelia "$DEST/bin/kindelia" "\$@"
LAUNCH
chmod +x "$DEST/kiwallet" "$DEST/kiwallet.py"
mkdir -p "$HOME/.local/bin" && ln -sf "$DEST/kiwallet" "$HOME/.local/bin/kiwallet"

# WSL: put a "Ki Wallet" shortcut on the Windows desktop.
if grep -qi microsoft /proc/version 2>/dev/null && [ -z "$KIWALLET_NO_SHORTCUT" ]; then
  WINHOME=$(cmd.exe /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r') || true
  if [ -n "$WINHOME" ]; then
    DESK="$(wslpath "$WINHOME")/Desktop"
    [ -d "$DESK" ] || DESK="$(wslpath "$WINHOME")/OneDrive/Desktop"
    if [ -d "$DESK" ]; then
      {
        printf '@echo off\r\n'
        printf 'title Ki Wallet\r\n'
        printf 'rem Starts Ki Wallet inside WSL; it opens in your browser. Close this window to quit.\r\n'
        printf 'wsl.exe -d %s -u %s -- "%s/kiwallet"\r\n' "$WSL_DISTRO_NAME" "$(id -un)" "$DEST"
        printf 'pause\r\n'
      } > "$DESK/Ki Wallet.bat"
      echo "  added a Ki Wallet shortcut to your Windows desktop"
    fi
  fi
fi

say "Done."
echo "Start it with:  $DEST/kiwallet     (or 'kiwallet' if ~/.local/bin is on your PATH)"
echo "It opens http://127.0.0.1:8422/ in your browser."

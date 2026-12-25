#!/bin/sh
set -eu

VERSION=24.10.8
SDK_NAME="openwrt-sdk-${VERSION}-x86-64_gcc-13.3.0_musl.Linux-x86_64.tar.zst"
SDK_URL="https://downloads.openwrt.org/releases/${VERSION}/targets/x86/64/${SDK_NAME}"
SDK_SHA256=ac4a0405d2eea821b06f93c14ba13ffa90ad0457648903df7dde02570027ab21
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WORK=${WORK:-"${ROOT}/.build"}
mkdir -p "$WORK"
cd "$WORK"

if [ ! -f "$SDK_NAME" ]; then
    curl --fail --location --retry 3 --output "$SDK_NAME" "$SDK_URL"
fi
printf '%s  %s\n' "$SDK_SHA256" "$SDK_NAME" | sha256sum --check --status
tar --zstd -xf "$SDK_NAME"
SDK_DIR=$(find . -maxdepth 1 -type d -name "openwrt-sdk-${VERSION}-x86-64_gcc-13.3.0_musl.Linux-x86_64" -print -quit)
test -n "$SDK_DIR"
mkdir -p "$SDK_DIR/package/link-diagnostics"
cp "$ROOT/Makefile" "$SDK_DIR/package/link-diagnostics/Makefile"
cp -R "$ROOT/src" "$SDK_DIR/package/link-diagnostics/"
cp "$ROOT/LICENSE" "$SDK_DIR/package/link-diagnostics/LICENSE"
mkdir -p "$ROOT/dist"
PKG_DIR=$(mktemp -d "$WORK/package-root.XXXXXX")
mkdir -p "$PKG_DIR/usr/bin" "$PKG_DIR/usr/share/licenses/link-diagnostics" "$PKG_DIR/CONTROL"
install -m 0755 "$ROOT/src/link_diagnostics.py" "$PKG_DIR/usr/bin/link-diagnostics"
install -m 0644 "$ROOT/LICENSE" "$PKG_DIR/usr/share/licenses/link-diagnostics/LICENSE"
cat > "$PKG_DIR/CONTROL/control" <<'EOF'
Package: link-diagnostics
Version: 0.1.0-1
Depends: python3-light, curl, ip-full, iw-full
Architecture: all
Section: net
Description: Private link snapshots and explicit bound network diagnostics
EOF
"$SDK_DIR/scripts/ipkg-build" -c -o 0 -g 0 "$PKG_DIR" "$ROOT/dist"
python3 "$ROOT/tools/verify-ipk.py" "$ROOT"/dist/link-diagnostics_*.ipk

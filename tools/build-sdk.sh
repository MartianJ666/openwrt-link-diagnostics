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
(cd "$SDK_DIR" && make defconfig && ./scripts/feeds update packages && ./scripts/feeds install python3-light && make defconfig && make package/link-diagnostics/compile V=s)
mkdir -p "$ROOT/dist"
find "$SDK_DIR/bin/packages" -type f -name 'link-diagnostics_*.ipk' -exec cp -f {} "$ROOT/dist/" \;
test -n "$(find "$ROOT/dist" -maxdepth 1 -type f -name 'link-diagnostics_*.ipk' -print -quit)"
python3 "$ROOT/tools/verify-ipk.py" "$ROOT"/dist/link-diagnostics_*.ipk

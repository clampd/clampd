#!/usr/bin/env bash
# Install pinned Zig and cargo-zigbuild for the Linux release builds. Zig is
# the C cross-compiler for the bundled SQLite (and other C in the tree), so
# one x86_64 runner builds both static musl binaries (docs/release.md).
#   tools/release/setup-zig.sh <install-dir>
# Prints nothing but errors; adds <install-dir>/zig to GITHUB_PATH when set.
set -euo pipefail

ZIG_VERSION=0.17.1
ZIG_SHA256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a # zig-x86_64-linux
ZIGBUILD_VERSION=0.25.1

dir=$1
[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || { echo "setup-zig.sh: Linux x86_64 only" >&2; exit 1; }
mkdir -p "$dir"
tarball="zig-x86_64-linux-$ZIG_VERSION.tar.xz"
curl -fsSL --proto '=https' --tlsv1.2 -o "$dir/$tarball" "https://ziglang.org/download/$ZIG_VERSION/$tarball"
echo "$ZIG_SHA256  $dir/$tarball" | sha256sum -c --quiet -
tar -xJf "$dir/$tarball" -C "$dir"
mv "$dir/zig-x86_64-linux-$ZIG_VERSION" "$dir/zig"
rm "$dir/$tarball"
cargo install --locked --quiet "cargo-zigbuild@$ZIGBUILD_VERSION"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$dir/zig" >> "$GITHUB_PATH"; fi

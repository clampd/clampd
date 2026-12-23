#!/usr/bin/env bash
# Reproducible release build of the clampd binary.
#   tools/release/build.sh <target> <builder> <version> <out-dir>
# <builder>: zig (Linux musl: `cargo zigbuild`, Zig compiles and links the
# C code such as the bundled SQLite; tools/release/setup-zig.sh installs it)
# or cc (macOS: the system toolchain).
# Run from the repository root. The same inputs give a bit-for-bit identical
# binary from any checkout path (checked by the release workflow's rebuild job).
set -euo pipefail

target=$1 builder=$2 version=$3 out=$4
root=$(pwd)

export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export CARGO_INCREMENTAL=0
export RUSTFLAGS="--remap-path-prefix=$root=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup"
rustup target add "$target"
case "$builder" in
  zig) cargo zigbuild --profile dist --locked -p clampd --target "$target" ;;
  cc)
    export "CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER=cc"
    cargo build --profile dist --locked -p clampd --target "$target"
    ;;
  *) echo "build.sh: builder must be zig or cc" >&2; exit 2 ;;
esac

mkdir -p "$out"
cp "${CARGO_TARGET_DIR:-target}/$target/dist/clampd" "$out/clampd-$version-$target"
shasum -a 256 "$out/clampd-$version-$target"

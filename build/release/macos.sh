#!/bin/bash
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
set -euo pipefail
target=${1:?missing Rust target}
case "$target" in aarch64-apple-darwin|x86_64-apple-darwin) ;; *) exit 2 ;; esac
export CAUTION_CLI_GIT_SHA=${2:?missing reviewed commit} SOURCE_DATE_EPOCH=1
export CARGO_TARGET_DIR="$PWD/target" CARGO_INCREMENTAL=0 MACOSX_DEPLOYMENT_TARGET=12.0
for tool in rustup perl pkg-config; do
    command -v "$tool" >/dev/null || { echo "Missing required macOS build tool: $tool" >&2; exit 1; }
done
# Use the selected Apple toolchain for both native and cross builds.
unset OPENSSL_NO_VENDOR NIX_LDFLAGS NIX_CFLAGS_COMPILE RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
SDKROOT=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
CC=$(/usr/bin/xcrun --sdk macosx --find clang)
CXX=$(/usr/bin/xcrun --sdk macosx --find clang++)
AR=$(/usr/bin/xcrun --sdk macosx --find ar)
export SDKROOT CC CXX AR
if [[ -z ${LIBCLANG_PATH:-} && -f "$(dirname "$CC")/../lib/libclang.dylib" ]]; then
    export LIBCLANG_PATH="$(dirname "$CC")/../lib"
fi
export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$CC" CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER="$CC"
version=1.100.0
rustup toolchain install "$version" --profile minimal --target "$target" --no-self-update
rustup run "$version" cargo fetch --locked --target "$target"
rustup run "$version" cargo build --release --frozen --target "$target" --bin caution
binary="$CARGO_TARGET_DIR/$target/release/caution"
load_commands=$(/usr/bin/otool -l "$binary")
if [[ $load_commands == *'/nix/store/'* ]]; then
    echo 'Refusing macOS executable with Nix store load commands' >&2
    exit 1
fi

#!/bin/bash
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
set -euo pipefail
export CAUTION_CLI_GIT_SHA=${1:?missing reviewed commit}
export RUSTFLAGS='--remap-path-prefix=/build=. -C strip=symbols'
export OPENSSL_STATIC=1
export OPENSSL_LIB_DIR="$CAUTION_OPENSSL_STATIC/lib"
export OPENSSL_INCLUDE_DIR="$CAUTION_OPENSSL_DEV/include"
cargo build --jobs 16 --frozen --release --target aarch64-unknown-linux-gnu --bin caution
install -m755 target/aarch64-unknown-linux-gnu/release/caution /caution
# Distribute a glibc executable, not a Nix closure. Check every loader dependency.
patchelf --set-interpreter /lib/ld-linux-aarch64.so.1 --remove-rpath /caution
[[ $(patchelf --print-interpreter /caution) == /lib/ld-linux-aarch64.so.1 ]]
[[ -z $(patchelf --print-rpath /caution) ]]
needed=$(patchelf --print-needed /caution)
while read -r lib; do
    case "$lib" in
        libc.so.6|libgcc_s.so.1|libm.so.6|libpthread.so.0|libdl.so.2|librt.so.1|libudev.so.1|libpcsclite.so.1|ld-linux-aarch64.so.1) ;;
        *) echo "Unexpected runtime dependency: $lib" >&2; exit 1 ;;
    esac
done <<< "$needed"

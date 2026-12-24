#!/bin/bash
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
set -euo pipefail

check_binary() {
    local file=$1 arch=$2 libs
    [[ $(llvm-lipo -archs "$file" | xargs) == "$arch" ]]
    libs=$(llvm-objdump --macho --dylibs-used "$file")
    printf '%s\n' "$libs"
    grep -Fq '/System/Library/Frameworks/PCSC.framework/Versions/A/PCSC ' <<< "$libs"
    # No libraries from the build environment may be required on the Mac.
    awk 'NR > 1 && $1 !~ /^\/(System\/Library\/Frameworks|usr\/lib)\// {exit 1}' <<< "$libs"
}

cross() {
    local triple=$1 arch=$2 cc=$3
    if [[ $mode == probe ]]; then
        "$cc" -x c - -o "/tmp/probe-$arch" -framework PCSC -framework Security \
            -framework SystemConfiguration -framework IOKit -framework CoreFoundation <<'C'
extern int SCardEstablishContext(unsigned, const void *, const void *, int *);
int main(void) {
    int context;
    return SCardEstablishContext(0, 0, 0, &context);
}
C
        check_binary "/tmp/probe-$arch" "$arch"
        return
    fi
    local suffix=${triple//-/_}
    export "CC_$suffix=$cc" "CXX_$suffix=$cc++" "AR_$suffix=llvm-ar" "RANLIB_$suffix=llvm-ranlib"
    export "CARGO_TARGET_${suffix^^}_LINKER=$cc"
    export "BINDGEN_EXTRA_CLANG_ARGS_$suffix=--target=$triple -isysroot $SDKROOT -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
    cargo build --jobs 4 --release --frozen --target "$triple" --bin caution
    local binary="target/$triple/release/caution"
    check_binary "$binary" "$arch"
    install -Dm755 "$binary" "/export/caution-macos-$arch"
    # Keep host build dependencies, discard architecture-specific intermediates.
    rm -rf "target/$triple"
}

mode=${1:?expected probe or build}
if [[ $mode == build ]]; then
    [[ ${CAUTION_CLI_GIT_SHA:-} =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]
    export LIBCLANG_PATH=$(llvm-config --libdir)
elif [[ $mode != probe ]]; then
    exit 2
fi
cross x86_64-apple-darwin x86_64 o64-clang
cross aarch64-apple-darwin arm64 oa64-clang

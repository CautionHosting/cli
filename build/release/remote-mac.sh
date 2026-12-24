#!/bin/bash
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# Invoked via SSH. Reserve stdout for the receipt and executable.
set -euo pipefail
ref=$1
triple=$2
archive_sha=$3
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]]
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > source.tar.gz
printf '%s  source.tar.gz\n' "$archive_sha" | shasum -a 256 -c - >&2
tar -xzf source.tar.gz
cd caution-cli
/bin/bash build/release/macos.sh "$triple" "$ref" >&2
binary=target/$triple/release/caution
version=$(CAUTION_NO_UPDATE_CHECK=1 "$binary" --version)
[[ $version == "caution "*"+${ref:0:12}" ]]
echo "$version ($triple)" >&2
hash=$(shasum -a 256 "$binary")
printf '%s %s %s %s\n' "$ref" "$triple" "$archive_sha" "${hash%% *}"
cat "$binary"

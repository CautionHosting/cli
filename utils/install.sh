#!/bin/bash
# SPDX-FileCopyrightText: 2025 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

set -e

BINARY_NAME="caution"
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE="$REPO_ROOT/out/caution-linux-x86_64"
INSTALL_DIR="${HOME}/.local/bin"

# Check if source binary exists
if [ ! -f "$SOURCE" ]; then
    echo "Error: $SOURCE not found"
    echo "Run 'make -C \"$REPO_ROOT\" build' first to build the CLI"
    exit 1
fi

# Create install directory if it doesn't exist
mkdir -p "$INSTALL_DIR"

# Rename on the same filesystem so running processes keep their old executable.
destination="$INSTALL_DIR/$BINARY_NAME"
if [ -d "$destination" ]; then
    echo "Error: $destination is a directory" >&2
    exit 1
fi
staged=$(mktemp "$INSTALL_DIR/.$BINARY_NAME.XXXXXXXX")
trap 'rm -f "$staged"' EXIT
cp "$SOURCE" "$staged"
chmod 0755 "$staged"
mv -f "$staged" "$destination"
trap - EXIT

echo "Installed $BINARY_NAME to $INSTALL_DIR/$BINARY_NAME"

# Check if install dir is in PATH
if [[ ":$PATH:" != *":$INSTALL_DIR:"* ]]; then
    echo ""
    echo "Note: $INSTALL_DIR is not in your PATH"
    echo "Add this to your shell profile (~/.bashrc, ~/.zshrc, etc.):"
    echo ""
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
fi

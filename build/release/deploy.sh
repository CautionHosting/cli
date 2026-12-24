#!/bin/bash
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# Run on the website host. Read installer bytes on stdin and serialize promotions.
set -euo pipefail
cd "$1"
expected=$2
new=$3
exec 9<.
flock -x 9
[[ ! -L install.sh ]]
current=absent
if [[ -e install.sh ]]; then
    [[ -f install.sh ]]
    hash=$(sha256sum install.sh)
    current=${hash%% *}
fi
if [[ $current == "$new" ]]; then cat >/dev/null; exit 0; fi
[[ $current == "$expected" ]] || { echo 'Website installer changed during release' >&2; exit 1; }
work=$(mktemp -d .installer.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cat > "$work/new"
printf '%s  %s\n' "$new" "$work/new" | sha256sum -c -
chmod 644 "$work/new"
if [[ $current != absent ]]; then ln install.sh "$work/old"; fi
mv -f "$work/new" install.sh
if ! curl -qfsS --max-time 30 --proto '=https' https://caution.co/install.sh -o "$work/check" ||
   ! cmp -s install.sh "$work/check"; then
    if [[ $current == absent ]]; then rm install.sh; else mv -f "$work/old" install.sh; fi
    echo 'Website verification failed, restored previous installer' >&2
    exit 1
fi

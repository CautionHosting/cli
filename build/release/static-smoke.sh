#!/bin/bash
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# Run with an isolated environment and a disposable home.
set -euo pipefail
binary=$1
ref=$2
fixture=$3
export LC_ALL=C CAUTION_NO_UPDATE_CHECK=1 CAUTION_ACCEPT_ENV_RISK=1
cd "$HOME"
headers=$(readelf -lW "$binary")
dynamic=$(readelf -dW "$binary")
if grep -Eq '^[[:space:]]+INTERP[[:space:]]' <<<"$headers" || grep -Fq '(NEEDED)' <<<"$dynamic"; then
    echo 'Expected a statically linked Linux executable' >&2
    exit 1
fi
[[ $("$binary" --version) == "caution "*"+${ref:0:12}" ]]
export GNUPGHOME="$HOME/keys"
mkdir -m 700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent || true' EXIT
# Keep the harness private without masking overly broad CLI output modes.
umask 077
cli() (
    umask 022
    timeout 60 "$binary" --url http://127.0.0.1:9 secret "$@" </dev/null
)
check_private() {
    local mode
    mode=$(stat -c %a "$1")
    if [[ $mode != 600 ]]; then
        echo "Expected mode 0600 for $1, got $mode" >&2
        exit 1
    fi
}
cli keygen --name 'Release smoke test' --email test@example.invalid --shoot-self-in-foot holder.asc
check_private holder.private.asc
gpg --no-options --batch --import holder.private.asc
python3 -I - "$fixture" <<'PY'
import json
from pathlib import Path
import sys
bundle = json.loads(Path(sys.argv[1]).read_text())
bundle['original']['public_key'] = Path('holder.asc').read_text()
Path('bundle.json').write_text(json.dumps(bundle))
PY
printf 'CHECK=disposable-value\n' > fixture.env
cli encrypt --allow-legacy --bundle bundle.json --env-file fixture.env --secrets-dir encrypted
check_private encrypted/CHECK.asc
gpg --no-options --batch --output initial --decrypt encrypted/CHECK.asc
printf disposable-value | cmp - initial
# Re-encrypt a selected key over a file with the old, broader permissions.
chmod 0644 encrypted/CHECK.asc
printf 'CHECK=replacement-value\n' > fixture.env
cli encrypt CHECK --allow-legacy --bundle bundle.json --env-file fixture.env --secrets-dir encrypted
check_private encrypted/CHECK.asc
gpg --no-options --batch --output actual --decrypt encrypted/CHECK.asc
printf replacement-value | cmp - actual

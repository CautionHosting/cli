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
cli() { timeout 60 "$binary" --url http://127.0.0.1:9 secret "$@" </dev/null; }
cli keygen --name 'Release smoke test' --email test@example.invalid --shoot-self-in-foot holder.asc
[[ $(stat -c %a holder.private.asc) == 600 ]]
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
gpg --no-options --batch --output actual --decrypt encrypted/CHECK.asc
printf disposable-value | cmp - actual

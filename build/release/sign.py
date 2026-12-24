#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
"""Sign reviewed native artifacts or render the release-pinned bootstrap. Never publish."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "utils"))
import release


def sign(binary, ref, signer):
    if not re.fullmatch(r"caution-(linux|macos)-(arm64|x86_64)", binary.name):
        raise ValueError("Expected a native binary named caution-<os>-<arch>")
    manifest = binary.with_name(binary.name + ".manifest")
    expected = f"{release.digest(binary)}  {binary.name}  {ref}\n".encode()
    if manifest.read_bytes() != expected:
        raise ValueError("Native manifest does not match the binary, platform and reviewed HEAD")
    destination = manifest.with_suffix(".manifest.asc")
    if os.path.lexists(destination):
        raise ValueError(f"Refusing to overwrite {destination}")
    with tempfile.TemporaryDirectory(dir=binary.parent) as temporary:
        signature = Path(temporary) / "signature.asc"
        release.run([*release.tool("GPG", "gpg"), "--batch", "--armor", "--detach-sign",
                     "--local-user", signer, "--output", str(signature), str(manifest)])
        release.verify_signature(signature, manifest, signer)
        os.link(signature, destination)
    print(f"Signed {destination}")


def render(directory, ref, signer):
    key = release.run([*release.tool("GPG", "gpg"), "--no-options", "--batch", "--armor",
                       "--export-options", "export-minimal", "--export", signer],
                      capture_output=True, text=True).stdout.strip()
    if not key.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----") or "CAUTION_KEY" in key:
        raise ValueError("No exportable public key for the pinned fingerprint")
    template = (release.ROOT / "build/release/install.sh.in").read_text()
    script = template.replace("@COMMIT@", ref).replace("@SIGNER@", signer).replace("@PUBLIC_KEY@", key)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "install.sh").open("x") as output:
        output.write(script)
    print(f"Prepared {directory}/install.sh for native-{ref}. Review before publishing.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("sign", "installer"))
    args = parser.parse_args()
    signer = os.environ.get("NATIVE_SIGNER", "").upper()
    if not re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", signer):
        raise ValueError("Set NATIVE_SIGNER to the independently approved full primary GPG fingerprint")
    ref = release.check_release()
    if args.action == "sign":
        sign(Path(os.environ.get("NATIVE_BINARY", "")).absolute(), ref, signer)
    else:
        render(Path("out/release") / ref, ref, signer)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Native release failed: {error}")

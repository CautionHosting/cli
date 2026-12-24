#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Release bundles from immutable Git source. release.env is data, never shell code."""

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile


BINARY = "caution-linux-x86_64"
ASSETS = (BINARY, "source.tar.gz", "release.env", "Cargo.lock", "Containerfile")
FIELDS = ("VERSION", "GIT_REF", "GIT_AUTHOR", "GIT_PUBKEY", "GIT_TIMESTAMP", "SOURCE_DATE_EPOCH")
ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def git(*args):
    return run(["git", "-C", str(ROOT), *args], capture_output=True, text=True).stdout.rstrip("\n")


def tool(name, default):
    args = shlex.split(os.environ.get(name, default))
    if not args:
        raise ValueError(f"{name} must name an executable")
    return args


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def read_metadata(path):
    result = {}
    for line in path.read_text().splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in FIELDS or key in result:
            raise ValueError("Malformed release.env: expected unique literal KEY=value fields")
        result[key] = value
    if set(result) != set(FIELDS):
        raise ValueError("release.env is missing required release identity fields")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", result["GIT_REF"]):
        raise ValueError("GIT_REF must be an immutable full commit hash")
    if result["SOURCE_DATE_EPOCH"] != "1":
        raise ValueError("SOURCE_DATE_EPOCH must be 1, matching the pinned Containerfile")
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", result["VERSION"]):
        raise ValueError("Invalid release VERSION")
    return result


def manifest(directory):
    return "".join(f"{digest(directory / name)}  {name}\n" for name in ASSETS)


def check_bundle(directory):
    entries = {}
    for line in (directory / "manifest.txt").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ?([^/\\]+)", line)
        if not match or match[2] not in ASSETS or match[2] in entries:
            raise ValueError("Malformed manifest: expected unique release asset hashes")
        entries[match[2]] = match[1]
    if set(entries) != set(ASSETS):
        raise ValueError("Manifest is missing required release asset hashes")
    if not (directory / "release.env").is_file():
        raise ValueError("Missing release.env")
    for name, expected in entries.items():
        path = directory / name
        if path.exists() and (not path.is_file() or digest(path) != expected):
            raise ValueError(f"Release manifest does not match {name}")
    metadata = read_metadata(directory / "release.env")
    if not (directory / BINARY).exists():
        print("No release binary present: verified signed release metadata only.")
    return metadata


def verify_signature(signature, manifest_path, fingerprint):
    status = run([*tool("GPG", "gpg"), "--batch", "--status-fd=1", "--verify",
                  str(signature), str(manifest_path)], stdout=subprocess.PIPE, text=True).stdout
    primary_fingerprints = []
    for line in status.splitlines():
        if not line.startswith("[GNUPG:] VALIDSIG "):
            continue
        fields = line.split()[2:]
        # GnuPG reports the signing (possibly subkey) fingerprint first and an
        # optional primary-key fingerprint last. Never infer identity from a UID.
        if len(fields) not in (9, 10) or not all(
                re.fullmatch(r"[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64}", value)
                for value in (fields[0], fields[-1] if len(fields) == 10 else fields[0])):
            raise ValueError("Malformed GPG VALIDSIG status")
        primary_fingerprints.append((fields[-1] if len(fields) == 10 else fields[0]).upper())
    if primary_fingerprints != [fingerprint.upper()]:
        raise ValueError("Signature primary fingerprint does not match its scoped filename")


def verify(directory):
    metadata = check_bundle(directory)
    signatures = sorted(directory.glob("manifest.*.asc"))
    if not signatures:
        raise ValueError("No release signatures found. Run make sign-cli first.")
    for signature in signatures:
        if not re.fullmatch(r"manifest\.(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})\.asc", signature.name):
            raise ValueError(f"Invalid fingerprint-scoped signature name: {signature.name}")
        verify_signature(signature, directory / "manifest.txt", signature.name.split(".")[1])
    return metadata


def check_release():
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Release requires a clean reviewed checkout")
    ref = git("rev-parse", "HEAD")
    if os.environ.get("CAUTION_CLI_GIT_SHA", ref) != ref:
        raise ValueError("Release identity must match HEAD")
    if os.environ.get("SOURCE_DATE_EPOCH", "1") != "1":
        raise ValueError("SOURCE_DATE_EPOCH must be 1, matching the pinned Containerfile")
    return ref


def archive_source(ref):
    archive = run(["git", "-C", str(ROOT), "-c", "tar.umask=0022", "archive",
                   "--format=tar", "--prefix=caution-cli/", ref],
                  capture_output=True).stdout
    compressed = io.BytesIO()
    # GzipFile also fixes the OS header byte across Python versions/host platforms.
    with gzip.GzipFile(fileobj=compressed, mode="wb", filename="", mtime=0) as stream:
        stream.write(archive)
    return compressed.getvalue()


def extract_source(archive, destination):
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
        for member in source.getmembers():
            name = PurePosixPath(member.name)
            # The CLI source contains no symlinks/submodules. Fail closed if that changes.
            if (name.is_absolute() or ".." in name.parts or not name.parts
                    or name.parts[0] != "caution-cli" or not (member.isfile() or member.isdir())):
                raise ValueError(f"Unsupported or unsafe source archive member: {member.name}")
        source.extractall(destination)
    return destination / "caution-cli"


def stagex_recipe(source):
    # The signed bundle always calls the asset Containerfile, including for
    # historical source commits that kept the recipe at the repository root.
    nested = source / "build/stagex/Containerfile"
    return nested if nested.is_file() else source / "Containerfile"


def build(source, destination, ref):
    export = destination / "export"
    # Build the archived commit, not the current working tree or release-provided shell input.
    run([*tool("DOCKER", "docker"), "buildx", "build", "--platform", "linux/amd64",
         "--no-cache", "--provenance=false", "--progress=plain", "--target", "export",
         "--build-arg", f"CAUTION_CLI_GIT_SHA={ref}",
         "--output", f"type=local,dest={export}", "-f", str(stagex_recipe(source)), str(source)])
    shutil.copyfile(export / "caution", destination / BINARY)
    (destination / BINARY).chmod(0o755)


def prepare(directory, ref):
    archive = archive_source(ref)
    (directory / "source.tar.gz").write_bytes(archive)
    with tempfile.TemporaryDirectory(prefix="caution-source-") as temporary:
        source = extract_source(archive, Path(temporary))
        package = (source / "Cargo.toml").read_text().split("[package]", 1)[1].split("[", 1)[0]
        version = re.search(r'^version\s*=\s*"([^"]+)"', package, re.MULTILINE)
        if not version:
            raise ValueError("Cannot determine CLI VERSION from reviewed Cargo.toml")
        metadata = {
            "VERSION": version[1], "GIT_REF": ref,
            "GIT_AUTHOR": git("show", "-s", "--format=%an", ref),
            "GIT_PUBKEY": git("show", "-s", "--format=%GK", ref),
            "GIT_TIMESTAMP": git("show", "-s", "--format=%cI", ref),
            "SOURCE_DATE_EPOCH": "1",
        }
        if any("\n" in value or "\r" in value for value in metadata.values()):
            raise ValueError("Release identity fields must each fit on one line")
        (directory / "release.env").write_text("".join(f"{key}={metadata[key]}\n" for key in FIELDS))
        read_metadata(directory / "release.env")
        shutil.copyfile(source / "Cargo.lock", directory / "Cargo.lock")
        shutil.copyfile(stagex_recipe(source), directory / "Containerfile")
        build(source, directory, ref)
    (directory / "manifest.txt").write_text(manifest(directory))


def release(directory):
    ref = check_release()
    if os.path.lexists(directory):
        raise ValueError("Refusing to overwrite a release. Choose a new RELEASE_DIR.")
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".caution-release-", dir=directory.parent) as temporary:
        staging = Path(temporary)
        prepare(staging, ref)
        directory.mkdir()  # Exclusive publication, including against empty directories/symlinks.
        for name in (*ASSETS, "manifest.txt"):
            shutil.move(str(staging / name), str(directory / name))
    print(f"Release prepared in {directory}. Next: make sign-cli RELEASE_DIR='{directory}'")


def sign(directory):
    check_bundle(directory)
    key = git("config", "--get", "user.signingkey")
    if not key:
        raise ValueError("git user.signingkey is not defined")
    listing = run([*tool("GPG", "gpg"), "--batch", "--with-colons", "--fingerprint",
                   "--list-secret-keys", key], capture_output=True, text=True).stdout
    fingerprints = []
    primary = False
    for line in listing.splitlines():
        fields = line.split(":")
        if fields[0] == "sec":
            primary = True
        elif fields[0] == "ssb":
            primary = False
        elif fields[0] == "fpr" and primary:
            fingerprints.append(fields[9].upper())
            primary = False
    if len(fingerprints) != 1 or not re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", fingerprints[0]):
        raise ValueError("Signing key must resolve to exactly one full primary fingerprint")
    destination = directory / f"manifest.{fingerprints[0]}.asc"
    if os.path.lexists(destination):
        raise ValueError(f"Refusing to overwrite signature: {destination.name}")
    with tempfile.TemporaryDirectory(prefix=".caution-sign-", dir=directory) as temporary:
        signature = Path(temporary) / "signature.asc"
        run([*tool("GPG", "gpg"), "--batch", "--armor", "--detach-sign", "--local-user", key,
             "--output", str(signature), str(directory / "manifest.txt")])
        verify_signature(signature, directory / "manifest.txt", fingerprints[0])
        # link is exclusive, so even concurrent signers cannot overwrite an existing signature.
        os.link(signature, destination)
    print(f"Signed: {destination}")


def reproduce(directory):
    metadata = verify(directory)
    ref = metadata["GIT_REF"]
    if git("rev-parse", "--verify", ref + "^{commit}") != ref:
        raise ValueError("Reviewed release commit is not available locally")
    with tempfile.TemporaryDirectory(prefix="caution-reproduce-") as temporary:
        staging = Path(temporary)
        # Regenerate all metadata from the local reviewed commit. Copying signed
        # metadata here would let false version/author/timestamp claims reproduce.
        prepare(staging, ref)
        if (staging / "manifest.txt").read_bytes() != (directory / "manifest.txt").read_bytes():
            raise ValueError("Reproduction mismatch: rebuilt manifest differs from the signed release")
    print("Reproduction successful: manifests match the reviewed commit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "release", "sign", "verify", "reproduce"))
    parser.add_argument("--release-dir", default=os.environ.get("RELEASE_DIR", "out/release"))
    args = parser.parse_args()
    os.chdir(ROOT)
    directory = Path(args.release_dir).absolute()
    if args.command == "check":
        check_release()
    else:
        {"release": release, "sign": sign, "verify": verify, "reproduce": reproduce}[args.command](directory)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, tarfile.TarError, subprocess.CalledProcessError) as error:
        print(f"Release failed: {error}", file=sys.stderr)
        sys.exit(1)

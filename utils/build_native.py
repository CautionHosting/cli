#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Build an inspected native release, separate from the StageX release assets."""

import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

import build_host
import release


ROOT = Path(__file__).resolve().parents[1]


def native_target(system, machine):
    """Return the public filename and explicit Rust target for this native host."""
    systems = {"Linux": ("linux", "unknown-linux-gnu"), "Darwin": ("macos", "apple-darwin")}
    architectures = {"x86_64": ("x86_64", "x86_64"), "amd64": ("x86_64", "x86_64"),
                     "aarch64": ("arm64", "aarch64"), "arm64": ("arm64", "aarch64")}
    if system not in systems or machine.lower() not in architectures:
        raise ValueError(f"Unsupported native platform: {system} {machine}")
    os_name, suffix = systems[system]
    arch, rust_arch = architectures[machine.lower()]
    return f"caution-{os_name}-{arch}", f"{rust_arch}-{suffix}"


def validate_executable(path, system, machine):
    """Inspect ELF/Mach-O headers, never execute an unvalidated build product.

    Linux toolchains normally emit the generic System V ELF OSABI (0), so both
    that and explicit Linux OSABI (3) are accepted. The explicit Linux Cargo
    target and fresh output directory additionally constrain the OS identity.
    Mach-O must explicitly declare macOS, not merely have an Apple CPU type.
    Universal/fat binaries and other formats fail closed.
    """
    filename, _ = native_target(system, machine)
    arm = filename.endswith("-arm64")
    if path.is_symlink() or not path.is_file() or not path.stat().st_mode & 0o111:
        raise ValueError("Build output must be a regular executable file")
    with path.open("rb") as source:
        header = source.read(64)
        if system == "Linux":
            if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
                    or header[7] not in (0, 3)):
                raise ValueError("Expected a 64-bit little-endian Linux ELF executable")
            kind, cpu, version = struct.unpack_from("<HHI", header, 16)
            if kind not in (2, 3) or cpu != (183 if arm else 62) or version != 1:
                raise ValueError("ELF executable architecture or type does not match native host")
            return
        if len(header) < 32 or header[:4] != b"\xcf\xfa\xed\xfe":
            raise ValueError("Expected a thin 64-bit little-endian macOS Mach-O executable")
        cpu, _, kind, count, size = struct.unpack_from("<IIIII", header, 4)
        if cpu != (0x0100000C if arm else 0x01000007) or kind != 2:
            raise ValueError("Mach-O executable architecture or type does not match native host")
        # Bound allocation and require every declared load command to be present.
        if size > 16 * 1024 * 1024 or count > size // 8:
            raise ValueError("Malformed Mach-O load commands")
        source.seek(32)
        commands = source.read(size)
    offset = 0
    macos = False
    for _ in range(count):
        if offset + 8 > len(commands):
            raise ValueError("Truncated Mach-O load commands")
        command, length = struct.unpack_from("<II", commands, offset)
        if length < 8 or length % 8 or offset + length > len(commands):
            raise ValueError("Malformed Mach-O load command")
        if command == 0x32:  # LC_BUILD_VERSION: platform, minos, sdk, ntools.
            if length < 24 or struct.unpack_from("<I", commands, offset + 8)[0] != 1:
                raise ValueError("Mach-O platform is not macOS")
            macos = True
        elif command == 0x24:  # LC_VERSION_MIN_MACOSX, used by older linkers.
            if length != 16:
                raise ValueError("Malformed macOS version load command")
            macos = True
        elif command in (0x25, 0x2F, 0x30):  # iOS, tvOS, watchOS.
            raise ValueError("Mach-O platform is not macOS")
        offset += length
    if offset != size or len(commands) != size or not macos:
        raise ValueError("Mach-O executable does not declare a valid macOS platform")


def output_paths(filename):
    directory = ROOT / "out" / "native"
    # Do not follow an output directory redirected into a StageX bundle.
    for parent in (directory.parent, directory):
        if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
            raise ValueError(f"Native output must be a real directory: {parent}")
    binary = directory / filename
    manifest = directory / (filename + ".manifest")
    for path in (binary, manifest):
        if os.path.lexists(path):
            raise ValueError(f"Refusing to overwrite native artifact: {path}")
    return binary, manifest


def build_native():
    ref = release.check_release()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", ref):
        raise ValueError("HEAD must be a full commit hash")
    system, machine = platform.system(), platform.machine()
    filename, target = native_target(system, machine)
    binary, manifest = output_paths(filename)
    cargo = release.tool("CARGO", "cargo")
    env = build_host.native_environment(system, os.environ, cargo)
    env.update(CAUTION_CLI_GIT_SHA=ref, SOURCE_DATE_EPOCH="1")
    # A fresh target directory and explicit target defeat stale release outputs,
    # CARGO_BUILD_TARGET and Cargo configuration pointing at another platform.
    with tempfile.TemporaryDirectory(prefix="caution-native-source-") as temporary:
        work = Path(temporary)
        source = release.extract_source(release.archive_source(ref), work)
        target_dir = work / "target"
        env["CARGO_TARGET_DIR"] = str(target_dir)
        args = [*cargo, "build", "--locked", "--release", "--bin", "caution",
                "--target", target, "--target-dir", str(target_dir)]
        if env.get("FEATURES"):
            args += ["--features", env["FEATURES"]]
        subprocess.run(args, cwd=source, env=env, check=True)
        product = target_dir / target / "release" / "caution"
        validate_executable(product, system, machine)
        # Catch checkout/identity changes during a long build before publication.
        if release.check_release() != ref:
            raise ValueError("HEAD changed during native build")
        output_paths(filename)
        binary.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".caution-native-", dir=binary.parent) as staging:
            staged_binary = Path(staging) / filename
            shutil.copyfile(product, staged_binary)
            staged_binary.chmod(0o755)
            staged_manifest = Path(staging) / manifest.name
            staged_manifest.write_bytes(
                f"{release.digest(staged_binary)}  {filename}  {ref}\n".encode("ascii"))
            # Exclusive links cannot overwrite files, directories or dangling
            # symlinks created after the preflight. Roll back only our own link.
            os.link(staged_binary, binary)
            try:
                os.link(staged_manifest, manifest)
            except OSError:
                if binary.samefile(staged_binary):
                    binary.unlink()
                raise
    print(f"Native release prepared: {binary}")
    return binary


def main():
    os.chdir(ROOT)
    build_native()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        print(f"Native build failed: {error}", file=sys.stderr)
        sys.exit(1)

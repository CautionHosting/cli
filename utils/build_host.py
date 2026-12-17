#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Native dependency preflight, adapted from Platform's build-cli-host recipe."""

import glob
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys


def output(args):
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    return result.stdout.strip() if result.returncode == 0 else ""


def hints(system):
    if system == "Darwin":
        return ("brew install llvm pkgconf\n"
                "  or: sudo port install pkgconfig clang-17\n"
                "  Xcode Command Line Tools: xcode-select --install")
    if system == "Linux":
        return ("Debian/Ubuntu: sudo apt install clang libclang-dev pkg-config "
                "libssl-dev libudev-dev libpcsclite-dev\n"
                "  Fedora: sudo dnf install clang clang-devel pkgconf-pkg-config "
                "openssl-devel systemd-devel pcsc-lite-devel")
    return "Install pkg-config, a C compiler/libclang, and OpenSSL 3.5+ development packages."


def fail(message, system):
    raise RuntimeError(f"{message}\n  {hints(system)}")


def native_environment(system, env, cargo):
    env = dict(env)
    if not shutil.which(cargo[0]):
        fail("Missing cargo. Install Rust using https://rustup.rs/", system)
    if not shutil.which("pkg-config"):
        fail("Missing pkg-config.", system)
    if system == "Darwin":
        if not shutil.which("xcrun"):
            fail("Missing Xcode Command Line Tools.", system)
        # The macOS targets build a pinned, static OpenSSL via openssl-src.
        env.pop("OPENSSL_NO_VENDOR", None)
    else:
        env["OPENSSL_NO_VENDOR"] = "1"
        required = ["openssl"]
        if system == "Linux":
            required += ["libudev", "libpcsclite"]
        result = subprocess.run(["pkg-config", "--exists", *required], env=env, check=False)
        if result.returncode:
            fail("Missing required native development packages: " + " ".join(required), system)
    compiler = shlex.split(env.get("CC", "cc"))
    if not compiler or not shutil.which(compiler[0]):
        if "CC" not in env and shutil.which("clang"):
            env["CC"] = "clang"
        else:
            fail("Missing C compiler.", system)
    directories = [env.get("LIBCLANG_PATH", "")]
    if shutil.which("llvm-config"):
        directories.append(output(["llvm-config", "--libdir"]))
    directories += ["/usr/lib/llvm-*/lib", "/usr/lib64", "/usr/lib", "/usr/local/lib",
                    "/opt/homebrew/opt/llvm/lib", "/usr/local/opt/llvm/lib",
                    "/opt/local/libexec/llvm-*/lib", "/Library/Developer/CommandLineTools/usr/lib",
                    "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib",
                    "/mingw64/bin", "/mingw64/lib"]
    if system == "Darwin" and shutil.which("xcode-select"):
        developer = output(["xcode-select", "-p"])
        if developer:
            directories.append(developer + "/Toolchains/XcodeDefault.xctoolchain/usr/lib")
    for directory in directories:
        if not directory:
            continue
        for pattern in ("libclang.so", "libclang.so.*", "libclang-*.so", "libclang.dylib", "libclang.dll"):
            matches = sorted(path for path in glob.glob(str(Path(directory) / pattern)) if Path(path).is_file())
            if matches:
                env["LIBCLANG_PATH"] = str(Path(matches[0]).parent)
                env["CARGO_NET_GIT_FETCH_WITH_CLI"] = "true"
                return env
    fail("Missing libclang. Set LIBCLANG_PATH to the directory "
         "containing libclang.so or libclang.dylib.", system)


def main():
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)
    cargo = shlex.split(os.environ.get("CARGO", "cargo"))
    if not cargo:
        raise RuntimeError("CARGO must name an executable")
    system = output(["uname", "-s"])
    env = native_environment(system, os.environ, cargo)
    args = [*cargo, "build", "--locked", "--release", "--bin", "caution"]
    if env.get("FEATURES"):
        args += ["--features", env["FEATURES"]]
    subprocess.run(args, env=env, check=True)
    target = Path(env.get("CARGO_TARGET_DIR", "target")) / "release" / "caution"
    destination = Path(env.get("OUT_DIR", "out")) / "caution-linux-x86_64"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(target, destination)
    destination.chmod(0o755)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Host build failed: {error}", file=sys.stderr)
        sys.exit(1)

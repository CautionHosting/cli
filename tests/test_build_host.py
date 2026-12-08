# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Native build fixtures with fake host tools. Never compile or install anything."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
FAKE_TOOL = r'''
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["TOOL_LOG"], "a") as log:
    log.write(json.dumps({"tool": name, "args": args,
                          "env": {key: os.environ.get(key) for key in
                                  ("PKG_CONFIG_PATH", "OPENSSL_DIR", "LIBCLANG_PATH", "CC",
                                   "OPENSSL_NO_VENDOR", "CAUTION_CLI_GIT_SHA")}}) + "\n")
if name == "uname":
    print(os.environ.get("FIXTURE_SYSTEM", "Darwin"))
elif name == "brew":
    if args[0] == "--prefix":
        print(str(pathlib.Path(os.environ["FIXTURE_PREFIX"]) / args[1]))
    elif "nettle@3" in args and os.environ.get("FIXTURE_UNVERSIONED_NETTLE"):
        sys.exit(1)
    elif os.environ.get("FIXTURE_NO_BREW_DEPS"):
        sys.exit(1)
elif name == "port":
    print("fixture (active)")
elif name == "pkg-config":
    sys.exit(int(os.environ.get("FIXTURE_PKG_FAIL", "0")))
elif name == "llvm-config":
    print(os.environ["FIXTURE_LIBCLANG"])
elif name == "cargo":
    if os.environ.get("FIXTURE_CARGO_FAIL"):
        sys.exit(6)
    binary = pathlib.Path(os.environ["CARGO_TARGET_DIR"]) / "release" / "caution"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"fake native binary, never executed")
elif name not in ("cc", "clang", "xcrun", "xcode-select"):
    raise AssertionError(name)
'''


class HostBuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cli-native-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "checkout with spaces"
        (self.repo / "utils").mkdir(parents=True)
        self.helper = self.repo / "utils/build_host.py"
        shutil.copyfile(ROOT / "utils/build_host.py", self.helper)
        self.bin = self.root / "fake tools"
        self.bin.mkdir()
        for name in ("uname", "brew", "pkg-config", "cargo", "cc", "clang", "xcrun", "llvm-config"):
            self.add_tool(name)
        self.libclang = self.root / "LLVM with spaces" / "lib"
        self.libclang.mkdir(parents=True)
        (self.libclang / "libclang.dylib").write_bytes(b"fixture, never loaded")
        self.log = self.root / "tools.jsonl"
        self.env = dict(os.environ, PATH=str(self.bin), HOME=str(self.root / "fake home"),
                        TOOL_LOG=str(self.log), FIXTURE_PREFIX=str(self.root / "Homebrew with spaces"),
                        FIXTURE_LIBCLANG=str(self.libclang), LIBCLANG_PATH=str(self.libclang),
                        CARGO_TARGET_DIR=str(self.repo / "target with spaces"),
                        OUT_DIR=str(self.repo / "output with spaces"), CARGO="cargo", FEATURES="",
                        CAUTION_CLI_GIT_SHA="a" * 40, PYTHONDONTWRITEBYTECODE="1")
        for key in ("CC", "OPENSSL_DIR", "PKG_CONFIG_PATH", "OPENSSL_NO_VENDOR"):
            self.env.pop(key, None)

    def add_tool(self, name):
        path = self.bin / name
        path.write_text(f"#!{sys.executable}\n" + FAKE_TOOL)
        path.chmod(0o755)

    def command(self, success=True, **overrides):
        result = subprocess.run([sys.executable, "-B", str(self.helper)], cwd=self.root,
                                env=dict(self.env, **overrides), capture_output=True, text=True,
                                check=False, timeout=10)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def calls(self, name):
        if not self.log.exists():
            return []
        return [call for call in map(json.loads, self.log.read_text().splitlines()) if call["tool"] == name]

    def test_homebrew_keg_only_nettle_and_openssl_detection_preserves_paths(self):
        self.command(PKG_CONFIG_PATH="/custom path/pkgconfig", FEATURES="fixture-feature")
        cargo = self.calls("cargo")[0]
        prefix = self.env["FIXTURE_PREFIX"]
        expected = ":".join(prefix + "/" + package + "/lib/pkgconfig"
                            for package in ("gmp", "nettle@3", "openssl@3")) + ":/custom path/pkgconfig"
        self.assertEqual(cargo["env"]["PKG_CONFIG_PATH"], expected)
        self.assertEqual(cargo["env"]["OPENSSL_DIR"], prefix + "/openssl@3")
        self.assertEqual(cargo["env"]["OPENSSL_NO_VENDOR"], "1")
        self.assertEqual(cargo["env"]["LIBCLANG_PATH"], str(self.libclang))
        brew_calls = [call["args"] for call in self.calls("brew")]
        self.assertIn(["list", "--versions", "nettle@3"], brew_calls)
        self.assertNotIn(["list", "--versions", "nettle"], brew_calls)
        self.assertNotIn(["--prefix", "nettle"], brew_calls)
        self.assertIn("--locked", cargo["args"])
        self.assertEqual(cargo["args"][-2:], ["--features", "fixture-feature"])
        binary = Path(self.env["OUT_DIR"]) / "caution-linux-x86_64"
        self.assertEqual(binary.read_bytes(), b"fake native binary, never executed")
        self.assertEqual(binary.stat().st_mode & 0o777, 0o755)

    def test_explicit_openssl_directory_is_preserved(self):
        self.command(OPENSSL_DIR="/my OpenSSL")
        self.assertEqual(self.calls("cargo")[0]["env"]["OPENSSL_DIR"], "/my OpenSSL")

    def test_unversioned_homebrew_nettle_fallback(self):
        self.command(FIXTURE_UNVERSIONED_NETTLE="1")
        path = self.calls("cargo")[0]["env"]["PKG_CONFIG_PATH"]
        self.assertIn("/nettle/lib/pkgconfig", path)
        self.assertNotIn("nettle@3", path)

    def test_macports_detection(self):
        (self.bin / "brew").unlink()
        self.add_tool("port")
        self.command()
        self.assertEqual(self.calls("cargo")[0]["env"]["OPENSSL_DIR"], "/opt/local")
        self.assertEqual(self.calls("cargo")[0]["env"]["PKG_CONFIG_PATH"], "/opt/local/lib/pkgconfig")

    def test_missing_pkg_config_has_actionable_macos_hints_without_cargo(self):
        (self.bin / "pkg-config").unlink()
        result = self.command(False)
        self.assertIn("Missing pkg-config", result.stderr)
        self.assertIn("brew install llvm pkgconf nettle@3 gmp openssl@3", result.stderr)
        self.assertIn("sudo port install", result.stderr)
        self.assertFalse(self.calls("cargo"))

    def test_missing_cargo_and_xcode_fail_before_build(self):
        (self.bin / "cargo").unlink()
        self.assertIn("Missing cargo", self.command(False).stderr)
        self.add_tool("cargo")
        (self.bin / "xcrun").unlink()
        result = self.command(False)
        self.assertIn("Xcode Command Line Tools", result.stderr)
        self.assertIn("xcode-select --install", result.stderr)
        self.assertFalse(self.calls("cargo"))

    def test_linux_requires_udev_and_pcsc_with_package_hints(self):
        result = self.command(False, FIXTURE_SYSTEM="Linux", FIXTURE_PKG_FAIL="1")
        self.assertIn("libudev libpcsclite", result.stderr)
        self.assertIn("libpcsclite-dev", result.stderr)
        self.assertIn("pcsc-lite-devel", result.stderr)
        self.assertFalse(self.calls("cargo"))

    def test_linux_success_and_clang_fallback(self):
        (self.bin / "cc").unlink()
        self.command(FIXTURE_SYSTEM="Linux")
        self.assertEqual(self.calls("cargo")[0]["env"]["CC"], "clang")
        self.assertIn("libpcsclite", self.calls("pkg-config")[0]["args"])

    def test_cargo_failure_publishes_no_output(self):
        self.command(False, FIXTURE_CARGO_FAIL="1")
        self.assertFalse(Path(self.env["OUT_DIR"]).exists())

    def test_missing_libclang_is_isolated_from_host_libraries(self):
        spec = importlib.util.spec_from_file_location("fixture_build_host", self.helper)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(helper.glob, "glob", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "Missing libclang"):
                helper.native_environment("Darwin", self.env, ["cargo"])
        self.assertFalse(self.calls("cargo"))

    def test_missing_compiler_has_actionable_hint(self):
        (self.bin / "cc").unlink()
        (self.bin / "clang").unlink()
        self.assertIn("Missing C compiler", self.command(False).stderr)
        self.assertFalse(self.calls("cargo"))


if __name__ == "__main__":
    unittest.main()

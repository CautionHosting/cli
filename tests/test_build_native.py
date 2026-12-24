# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Native release fixtures. Fake host tools never compile or execute artifacts."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
REF = "a" * 40
with mock.patch.object(sys, "path", [str(ROOT / "utils"), *sys.path]):
    spec = importlib.util.spec_from_file_location("fixture_build_native", ROOT / "utils/build_native.py")
    native = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native)


def elf(arm=False, abi=0, kind=3):
    header = bytearray(64)
    header[:8] = b"\x7fELF\x02\x01\x01" + bytes([abi])
    struct.pack_into("<HHI", header, 16, kind, 183 if arm else 62, 1)
    return bytes(header)


def macho(arm=False, platform=1, legacy=False, kind=2):
    command = (struct.pack("<IIII", 0x24, 16, 0, 0) if legacy else
               struct.pack("<IIIIII", 0x32, 24, platform, 0, 0, 0))
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C if arm else 0x01000007,
                         0, kind, 1, len(command), 0, 0)
    return header + command


FAKE_TOOL = r'''
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["TOOL_LOG"], "a") as log:
    log.write(json.dumps({"tool": name, "args": args, "cwd": os.getcwd(),
                          "env": {key: os.environ.get(key) for key in
                                  ("CAUTION_CLI_GIT_SHA", "SOURCE_DATE_EPOCH", "CARGO_TARGET_DIR",
                                   "CARGO_BUILD_TARGET", "OPENSSL_NO_VENDOR", "PKG_CONFIG_PATH")}}) + "\n")
marker = pathlib.Path(os.environ["FIXTURE_MARKER"])
if name == "git":
    args = args[2:]
    if args[:2] == ["-c", "tar.umask=0022"]:
        args = args[2:]
    if args[0] == "status":
        print(os.environ.get("FIXTURE_DIRTY", ""), end="")
        if marker.exists() and os.environ.get("FIXTURE_DIRTY_AFTER"):
            print(" M Cargo.lock")
    elif args[0] == "rev-parse":
        print(os.environ.get("FIXTURE_REF", "a" * 40) if not
              (marker.exists() and os.environ.get("FIXTURE_HEAD_AFTER")) else "b" * 40)
    elif args[0] == "archive":
        assert args[-1] == os.environ.get("FIXTURE_REF", "a" * 40), args
        sys.stdout.buffer.write(pathlib.Path(os.environ["FIXTURE_ARCHIVE"]).read_bytes())
    else:
        raise AssertionError(args)
elif name == "pkg-config":
    sys.exit(int(os.environ.get("FIXTURE_PKG_FAIL", "0")))
elif name == "llvm-config":
    print(os.environ["LIBCLANG_PATH"])
elif name == "cargo":
    if os.environ.get("FIXTURE_BUILD_FAIL"):
        sys.exit(6)
    source = pathlib.Path.cwd()
    assert (source / "Cargo.lock").read_bytes() == b"locked fixture\n"
    assert not (source / "working-tree-only").exists()
    assert not (source / ".git").exists()
    assert "--locked" in args and "--release" in args
    target = args[args.index("--target") + 1]
    output = pathlib.Path(args[args.index("--target-dir") + 1])
    assert str(output) == os.environ["CARGO_TARGET_DIR"]
    assert not output.exists(), "target must be fresh"
    if not os.environ.get("FIXTURE_NO_PRODUCT"):
        product = output / target / "release" / "caution"
        product.parent.mkdir(parents=True)
        if os.environ.get("FIXTURE_SYMLINK_PRODUCT"):
            product.symlink_to(os.environ["FIXTURE_EXECUTABLE"])
        else:
            product.write_bytes(pathlib.Path(os.environ["FIXTURE_EXECUTABLE"]).read_bytes())
            product.chmod(0o644 if os.environ.get("FIXTURE_NO_EXEC") else 0o755)
    marker.write_text("built")
elif name not in ("cc", "clang", "xcrun", "xcode-select"):
    raise AssertionError(name)
'''

RUNNER = '''
import os, platform, runpy, sys
platform.system = lambda: os.environ["FIXTURE_SYSTEM"]
platform.machine = lambda: os.environ["FIXTURE_MACHINE"]
sys.path.insert(0, os.path.dirname(sys.argv[1]))
runpy.run_path(sys.argv[1], run_name="__main__")
'''


class NativeTargetTests(unittest.TestCase):
    def test_all_supported_mappings_and_aliases(self):
        for system, name, suffix in (("Linux", "linux", "unknown-linux-gnu"),
                                     ("Darwin", "macos", "apple-darwin")):
            for machine, arch, rust_arch in (("x86_64", "x86_64", "x86_64"),
                                              ("AMD64", "x86_64", "x86_64"),
                                              ("aarch64", "arm64", "aarch64"),
                                              ("arm64", "arm64", "aarch64")):
                with self.subTest(system=system, machine=machine):
                    self.assertEqual(native.native_target(system, machine),
                                     (f"caution-{name}-{arch}", f"{rust_arch}-{suffix}"))

    def test_unsupported_platforms_fail_closed(self):
        for system, machine in (("Windows", "AMD64"), ("FreeBSD", "x86_64"),
                                ("Linux", "i686"), ("Darwin", "ppc64"), ("Linux", "")):
            with self.subTest(system=system, machine=machine):
                with self.assertRaisesRegex(ValueError, "Unsupported native platform"):
                    native.native_target(system, machine)


class ExecutableInspectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cli-native-header-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "caution"

    def validate(self, data, system="Linux", machine="x86_64"):
        self.path.write_bytes(data)
        self.path.chmod(0o755)
        native.validate_executable(self.path, system, machine)

    def test_linux_executables_for_both_cpus_and_osabi_values(self):
        for arm in (False, True):
            for abi in (0, 3):
                for kind in (2, 3):
                    with self.subTest(arm=arm, abi=abi, kind=kind):
                        self.validate(elf(arm, abi, kind), machine="arm64" if arm else "x86_64")

    def test_macos_modern_and_legacy_executables_for_both_cpus(self):
        for arm in (False, True):
            for legacy in (False, True):
                with self.subTest(arm=arm, legacy=legacy):
                    self.validate(macho(arm, legacy=legacy), "Darwin", "arm64" if arm else "x86_64")

    def test_wrong_os_architecture_format_and_type_are_rejected(self):
        cases = ((elf(True), "Linux", "x86_64"), (elf(), "Linux", "arm64"),
                 (elf(abi=9), "Linux", "x86_64"), (elf(kind=1), "Linux", "x86_64"),
                 (macho(), "Linux", "x86_64"), (elf(), "Darwin", "x86_64"),
                 (macho(True), "Darwin", "x86_64"), (macho(kind=6), "Darwin", "x86_64"),
                 (macho(platform=2), "Darwin", "x86_64"),
                 (macho(platform=7), "Darwin", "x86_64"),
                 (b"\xca\xfe\xba\xbe" + bytes(64), "Darwin", "x86_64"),
                 (b"#!/bin/sh\n", "Linux", "x86_64"), (elf()[:32], "Linux", "x86_64"),
                 (b"MZ" + bytes(64), "Linux", "x86_64"))
        for data, system, machine in cases:
            with self.subTest(data=data[:24], system=system, machine=machine):
                with self.assertRaises(ValueError):
                    self.validate(data, system, machine)

    def test_wrong_elf_class_endianness_and_version_are_rejected(self):
        for offset, value in ((4, 1), (5, 2), (6, 0), (20, 0)):
            data = bytearray(elf())
            data[offset] = value
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.validate(data)

    def test_malformed_macho_commands_fail_closed(self):
        cases = [macho()[:-1], macho()[:32], macho()[:16], bytes(64)]
        for offset, value in ((16, 20), (20, 0xFFFFFFFF), (36, 0), (36, 7), (36, 25)):
            data = bytearray(macho())
            struct.pack_into("<I", data, offset, value)
            cases.append(bytes(data))
        cases.append(macho()[:32] + struct.pack("<IIIIII", 1, 24, 0, 0, 0, 0))
        cases.append(macho()[:32] + struct.pack("<IIIIII", 0x25, 24, 0, 0, 0, 0))
        for data in cases:
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.validate(data, "Darwin")

    def test_missing_non_executable_and_symlink_products_are_rejected(self):
        with self.assertRaises(ValueError):
            native.validate_executable(self.path, "Linux", "x86_64")
        self.path.write_bytes(elf())
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            native.validate_executable(self.path, "Linux", "x86_64")
        link = self.path.with_name("link")
        link.symlink_to(self.path)
        self.path.chmod(0o755)
        with self.assertRaises(ValueError):
            native.validate_executable(link, "Linux", "x86_64")


class NativeBuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cli-native-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "checkout with spaces"
        (self.repo / "utils").mkdir(parents=True)
        for name in ("build_native.py", "build_host.py", "release.py"):
            shutil.copyfile(ROOT / "utils" / name, self.repo / "utils" / name)
        (self.repo / "working-tree-only").write_text("not reviewed source")
        self.tools = self.root / "fake tools"
        self.tools.mkdir()
        for name in ("git", "cargo", "cc", "pkg-config", "llvm-config", "xcrun"):
            path = self.tools / name
            path.write_text(f"#!{sys.executable}\n" + FAKE_TOOL)
            path.chmod(0o755)
        self.libclang = self.root / "LLVM with spaces"
        self.libclang.mkdir()
        for name in ("libclang.so", "libclang.dylib"):
            (self.libclang / name).write_bytes(b"fixture, never loaded")
        self.archive = self.root / "reviewed.tar"
        archive_bytes = io.BytesIO()
        with tarfile.open(fileobj=archive_bytes, mode="w") as archive:
            for name, data in {"Cargo.lock": b"locked fixture\n",
                               "Cargo.toml": b'[package]\nname = "cli"\nversion = "0.2.7"\n'}.items():
                member = tarfile.TarInfo("caution-cli/" + name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        self.archive.write_bytes(archive_bytes.getvalue())
        self.executable = self.root / "compiled product"
        self.executable.write_bytes(elf())
        self.executable.chmod(0o755)
        self.log = self.root / "tools.jsonl"
        self.env = dict(os.environ, PATH=str(self.tools), HOME=str(self.root / "fake home"),
                        TOOL_LOG=str(self.log), FIXTURE_ARCHIVE=str(self.archive),
                        FIXTURE_EXECUTABLE=str(self.executable), LIBCLANG_PATH=str(self.libclang),
                        FIXTURE_MARKER=str(self.root / "built"), CARGO="cargo", FEATURES="",
                        FIXTURE_SYSTEM="Linux", FIXTURE_MACHINE="x86_64", PYTHONDONTWRITEBYTECODE="1")
        for key in ("CAUTION_CLI_GIT_SHA", "SOURCE_DATE_EPOCH", "CC", "CARGO_TARGET_DIR",
                    "OUT_DIR", "OPENSSL_NO_VENDOR", "CARGO_BUILD_TARGET"):
            self.env.pop(key, None)

    def command(self, success=True, **overrides):
        result = subprocess.run([sys.executable, "-B", "-c", RUNNER,
                                 str(self.repo / "utils/build_native.py")], cwd=self.root,
                                env=dict(self.env, **overrides), capture_output=True,
                                text=True, check=False, timeout=10)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Native build failed:", result.stderr)
        return result

    def calls(self, tool):
        if not self.log.exists():
            return []
        return [call for call in map(json.loads, self.log.read_text().splitlines()) if call["tool"] == tool]

    def binary(self, filename="caution-linux-x86_64"):
        return self.repo / "out" / "native" / filename

    def assert_no_artifacts(self):
        self.assertEqual(list((self.repo / "out").rglob("*.manifest")), [])
        self.assertFalse(self.binary().exists())

    def test_all_four_native_artifacts_and_exact_ascii_manifests(self):
        for system, machine, filename, triple, data in (
                ("Linux", "x86_64", "caution-linux-x86_64", "x86_64-unknown-linux-gnu", elf()),
                ("Linux", "aarch64", "caution-linux-arm64", "aarch64-unknown-linux-gnu", elf(True)),
                ("Darwin", "x86_64", "caution-macos-x86_64", "x86_64-apple-darwin", macho()),
                ("Darwin", "arm64", "caution-macos-arm64", "aarch64-apple-darwin", macho(True))):
            with self.subTest(system=system, machine=machine):
                self.executable.write_bytes(data)
                self.command(FIXTURE_SYSTEM=system, FIXTURE_MACHINE=machine)
                binary = self.binary(filename)
                self.assertEqual(binary.read_bytes(), data)
                self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
                expected = f"{hashlib.sha256(data).hexdigest()}  {filename}  {REF}\n".encode("ascii")
                self.assertEqual(binary.with_name(filename + ".manifest").read_bytes(), expected)
                call = self.calls("cargo")[-1]
                self.assertEqual(call["args"][call["args"].index("--target") + 1], triple)
                self.assertEqual(call["env"]["CAUTION_CLI_GIT_SHA"], REF)
                self.assertEqual(call["env"]["SOURCE_DATE_EPOCH"], "1")
                self.assertNotEqual(Path(call["cwd"]), self.repo)
                self.assertFalse(Path(call["env"]["CARGO_TARGET_DIR"]).exists())
        self.assertFalse((self.repo / "out/caution-linux-x86_64").exists())

    def test_plain_script_entrypoint_detects_real_native_host(self):
        system, machine = native.platform.system(), native.platform.machine()
        filename, _ = native.native_target(system, machine)
        arm = filename.endswith("-arm64")
        self.executable.write_bytes(elf(arm) if system == "Linux" else macho(arm))
        result = subprocess.run([sys.executable, "-B", str(self.repo / "utils/build_native.py")],
                                cwd=self.root, env=self.env, capture_output=True, text=True,
                                check=False, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.binary(filename).is_file())

    def test_full_sha256_git_commit_is_preserved_in_manifest(self):
        ref = "c" * 64
        self.command(FIXTURE_REF=ref)
        self.assertTrue(self.binary().with_name(self.binary().name + ".manifest").read_bytes()
                        .endswith(f"  {ref}\n".encode("ascii")))

    def test_invalid_source_archive_publishes_nothing(self):
        self.archive.write_bytes(b"not a tar archive")
        self.command(False)
        self.assertFalse(self.calls("cargo"))
        self.assert_no_artifacts()

    def test_unsafe_source_archive_publishes_nothing(self):
        with tarfile.open(self.archive, mode="w") as archive:
            member = tarfile.TarInfo("caution-cli/../../escape")
            member.size = 1
            archive.addfile(member, io.BytesIO(b"x"))
        result = self.command(False)
        self.assertIn("Unsupported or unsafe source archive member", result.stderr)
        self.assertFalse(self.calls("cargo"))
        self.assertFalse((self.root / "escape").exists())
        self.assert_no_artifacts()

    def test_stale_and_cross_target_settings_cannot_supply_build_product(self):
        stale = self.repo / "old target/release/caution"
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b"stale cross-compiled binary")
        custom_out = self.root / "must not publish here"
        self.command(CARGO_TARGET_DIR=str(stale.parents[1]), CARGO_BUILD_TARGET="aarch64-apple-darwin",
                     OUT_DIR=str(custom_out), FEATURES="fixture-feature", PKG_CONFIG_PATH="/custom path")
        call = self.calls("cargo")[0]
        self.assertNotEqual(call["env"]["CARGO_TARGET_DIR"], str(stale.parents[1]))
        self.assertEqual(call["args"][-2:], ["--features", "fixture-feature"])
        self.assertEqual(call["env"]["PKG_CONFIG_PATH"], "/custom path")
        self.assertFalse(custom_out.exists())
        self.assertEqual(stale.read_bytes(), b"stale cross-compiled binary")

    def test_dirty_checkout_identity_epoch_and_bad_head_fail_before_dependencies(self):
        for overrides, expected in (({"FIXTURE_DIRTY": " M Cargo.toml"}, "clean reviewed checkout"),
                                    ({"CAUTION_CLI_GIT_SHA": "b" * 40}, "identity must match HEAD"),
                                    ({"SOURCE_DATE_EPOCH": "2"}, "SOURCE_DATE_EPOCH must be 1"),
                                    ({"FIXTURE_REF": "abc"}, "HEAD must be a full commit hash")):
            with self.subTest(overrides=overrides):
                self.assertIn(expected, self.command(False, **overrides).stderr)
                self.assertFalse(self.calls("cargo"))
                self.assertFalse(self.calls("pkg-config"))
                self.assert_no_artifacts()

    def test_unsupported_native_host_and_empty_cargo_fail_before_build(self):
        for overrides in ({"FIXTURE_SYSTEM": "Windows"}, {"FIXTURE_MACHINE": "i686"}, {"CARGO": " "}):
            with self.subTest(overrides=overrides):
                self.command(False, **overrides)
                self.assertFalse(self.calls("cargo"))
                self.assert_no_artifacts()

    def test_preflight_failure_has_native_dependency_guidance(self):
        result = self.command(False, FIXTURE_PKG_FAIL="1")
        self.assertIn("libudev libpcsclite", result.stderr)
        self.assertIn("libpcsclite-dev", result.stderr)
        self.assertFalse(self.calls("cargo"))
        self.assert_no_artifacts()

    def test_failed_missing_non_executable_and_symlink_build_outputs_publish_nothing(self):
        for override in ("FIXTURE_BUILD_FAIL", "FIXTURE_NO_PRODUCT", "FIXTURE_NO_EXEC", "FIXTURE_SYMLINK_PRODUCT"):
            with self.subTest(override=override):
                self.command(False, **{override: "1"})
                self.assert_no_artifacts()

    def test_wrong_architecture_and_os_build_outputs_publish_nothing(self):
        for data in (elf(True), macho(), elf(abi=9), b"not an executable"):
            with self.subTest(data=data):
                self.executable.write_bytes(data)
                self.command(False)
                self.assert_no_artifacts()

    def test_checkout_or_head_change_during_build_publishes_nothing(self):
        for override in ("FIXTURE_DIRTY_AFTER", "FIXTURE_HEAD_AFTER"):
            with self.subTest(override=override):
                Path(self.env["FIXTURE_MARKER"]).unlink(missing_ok=True)
                self.command(False, **{override: "1"})
                self.assert_no_artifacts()

    def test_existing_artifact_or_manifest_is_never_overwritten(self):
        for manifest in (False, True):
            for kind in ("file", "directory", "symlink"):
                with self.subTest(manifest=manifest, kind=kind):
                    path = self.binary()
                    if manifest:
                        path = path.with_name(path.name + ".manifest")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if kind == "file":
                        path.write_bytes(b"existing artifact")
                    elif kind == "directory":
                        path.mkdir()
                    else:
                        path.symlink_to(self.root / "missing")
                    self.assertIn("Refusing to overwrite", self.command(False).stderr)
                    self.assertFalse(self.calls("cargo"))
                    if kind == "file":
                        self.assertEqual(path.read_bytes(), b"existing artifact")
                    if kind == "directory":
                        path.rmdir()
                    else:
                        path.unlink()

    def test_output_directory_symlinks_and_files_are_rejected(self):
        for parent in (self.repo / "out", self.repo / "out/native"):
            for kind in ("file", "symlink"):
                with self.subTest(parent=parent, kind=kind):
                    parent.parent.mkdir(parents=True, exist_ok=True)
                    if kind == "file":
                        parent.write_bytes(b"not a directory")
                    else:
                        parent.symlink_to(self.root / "absent")
                    self.assertIn("real directory", self.command(False).stderr)
                    self.assertFalse(self.calls("cargo"))
                    parent.unlink()

    def test_second_build_refuses_existing_success_without_rebuilding(self):
        self.command()
        original = self.binary().read_bytes()
        self.command(False)
        self.assertEqual(len(self.calls("cargo")), 1)
        self.assertEqual(self.binary().read_bytes(), original)


class PublicationRaceTests(unittest.TestCase):
    def test_manifest_publication_failure_rolls_back_only_our_binary(self):
        with tempfile.TemporaryDirectory(prefix="cli-native-publish-") as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            real_link = os.link

            def run(args, **kwargs):
                target = args[args.index("--target") + 1]
                directory = Path(args[args.index("--target-dir") + 1])
                product = directory / target / "release/caution"
                product.parent.mkdir(parents=True)
                product.write_bytes(elf())
                product.chmod(0o755)

            def link(old, new):
                if str(new).endswith(".manifest"):
                    Path(new).write_bytes(b"concurrent writer")
                real_link(old, new)

            with mock.patch.object(native, "ROOT", root), \
                    mock.patch.object(native.platform, "system", return_value="Linux"), \
                    mock.patch.object(native.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(native.release, "check_release", return_value=REF), \
                    mock.patch.object(native.release, "archive_source", return_value=b"archive"), \
                    mock.patch.object(native.release, "extract_source", return_value=source), \
                    mock.patch.object(native.build_host, "native_environment", return_value={}), \
                    mock.patch.object(native.release, "tool", return_value=["cargo"]), \
                    mock.patch.object(native.subprocess, "run", side_effect=run), \
                    mock.patch.object(native.os, "link", side_effect=link):
                with self.assertRaises(FileExistsError):
                    native.build_native()
            self.assertFalse((root / "out/native/caution-linux-x86_64").exists())
            self.assertEqual((root / "out/native/caution-linux-x86_64.manifest").read_bytes(),
                             b"concurrent writer")
            self.assertEqual(list((root / "out/native").glob(".caution-native-*")), [])


if __name__ == "__main__":
    unittest.main()

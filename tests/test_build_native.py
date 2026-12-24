# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Native release fixtures. Check the platform matrix without executing foreign code."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
REF = "a" * 40
with mock.patch.object(sys, "path", [str(ROOT / "utils"), *sys.path]):
    spec = importlib.util.spec_from_file_location("fixture_build_native", ROOT / "build/release/build.py")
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


class ReleaseMatrixTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / 'archived checkout'
        self.source.mkdir()
        for obj, attr, value in [
            (native, 'ROOT', self.root),
            (native.platform, 'system', 'Darwin'), (native.platform, 'machine', 'arm64'),
            (native.release, 'check_release', REF), (native.release, 'archive_source', b'archive'),
            (native.release, 'extract_source', self.source),
        ]:
            patch = mock.patch.object(obj, attr, value if attr == 'ROOT' else mock.Mock(return_value=value))
            patch.start()
            self.addCleanup(patch.stop)

    def test_linux_exports_and_macos_cross_builds(self):
        for target, name, data, backend in [
            ('linux-amd64', 'linux-x86_64', elf(), 'stagex'),
            ('linux-arm64', 'linux-arm64', elf(True), 'nix'),
            ('macos-amd64', 'macos-x86_64', macho(), 'x86_64-apple-darwin'),
            ('macos-arm64', 'macos-arm64', macho(True), 'aarch64-apple-darwin'),
        ]:
            def run(args, **kwargs):
                if target.startswith('linux'):
                    self.assertEqual(args[1:5], ['buildx', 'build', '--platform', target.replace('-', '/')])
                    self.assertEqual(args[-1], str(self.source))
                    self.assertEqual(Path(args[args.index('-f') + 1]), self.source / f'build/{backend}/Containerfile')
                    self.assertIn(f'CAUTION_CLI_GIT_SHA={REF}', args)
                    export = args[args.index('--output') + 1].split('dest=')[1]
                    product = Path(export) / 'caution'
                else:
                    self.assertEqual(args[0], 'nix')
                    self.assertIn('--no-update-lock-file', args)
                    self.assertEqual(kwargs['cwd'], self.source)
                    self.assertEqual(args[-3:], ['build/nix/macos.sh', backend, REF])
                    product = self.source / 'target' / backend / 'release/caution'
                product.parent.mkdir(parents=True)
                product.write_bytes(data)
                product.chmod(0o755)

            with self.subTest(target=target), mock.patch.object(native.release, 'run', side_effect=run):
                binary = native.build_target(target)
                self.assertEqual(binary, self.root / 'out/release' / REF / f'caution-{name}')
                self.assertEqual(binary.read_bytes(), data)
                expected = f'{hashlib.sha256(data).hexdigest()}  {binary.name}  {REF}\n'.encode()
                self.assertEqual(binary.with_suffix('.manifest').read_bytes(), expected)
                with self.assertRaisesRegex(ValueError, 'overwrite'):
                    native.build_target(target)

    def test_mac_targets_require_apple_silicon_host(self):
        for system, machine in [('Linux', 'aarch64'), ('Darwin', 'x86_64')]:
            native.platform.system.return_value = system
            native.platform.machine.return_value = machine
            with self.assertRaisesRegex(ValueError, 'Apple Silicon'):
                native.build_target('macos-amd64')

    def test_rejects_wrong_architecture_and_changing_commit(self):
        artifact = self.source / 'binary'
        artifact.write_bytes(elf())
        artifact.chmod(0o755)
        with mock.patch.object(native, 'compile_target', return_value=artifact):
            with self.assertRaisesRegex(ValueError, 'architecture'):
                native.build_target('linux-arm64')
            native.release.check_release.side_effect = [REF, 'b' * 40]
            with self.assertRaisesRegex(ValueError, 'HEAD changed'):
                native.build_target('linux-amd64')
        self.assertFalse((self.root / 'out').exists())

    def test_rejects_redirected_output_and_partial_publication(self):
        (self.root / 'out').symlink_to(self.source)
        with self.assertRaisesRegex(ValueError, 'real directory'):
            native.build_target('linux-amd64')
        (self.root / 'out').unlink()
        artifact = self.source / 'binary'
        artifact.write_bytes(elf())
        artifact.chmod(0o755)
        real_link = os.link

        def link(old, new):
            if new.suffix == '.manifest':
                new.write_bytes(b'other writer')
            real_link(old, new)

        with mock.patch.object(native, 'compile_target', return_value=artifact), \
                mock.patch.object(native.os, 'link', side_effect=link):
            with self.assertRaises(FileExistsError):
                native.build_target('linux-amd64')
        binary = self.root / 'out/release' / REF / 'caution-linux-x86_64'
        self.assertFalse(binary.exists())
        self.assertEqual(binary.with_suffix('.manifest').read_bytes(), b'other writer')

    def test_make_groups_route_all_targets_without_signing(self):
        result = subprocess.run(['make', '-n', 'build-linux', 'build-macos'], cwd=ROOT,
                                check=True, capture_output=True, text=True)
        commands = [line for line in result.stdout.splitlines() if line.startswith('python3')]
        self.assertEqual(sorted(commands), sorted(f'python3 -B build/release/build.py {t}' for t in native.TARGETS))

    def test_pinned_build_inputs_and_offline_compile(self):
        nix = ROOT / 'build/nix'
        locked = json.loads((nix / 'flake.lock').read_text())['nodes']['nixpkgs']['locked']
        self.assertIn(locked['url'], (nix / 'flake.nix').read_text())
        self.assertTrue(locked['narHash'].startswith('sha256-'))
        for recipe in ('stagex', 'nix'):
            text = (ROOT / 'build' / recipe / 'Containerfile').read_text()
            self.assertIn('RUN --', text)
            self.assertIn('--network=none', text)
            self.assertIn('FROM scratch AS export', text)
            for line in text.splitlines():
                if line.startswith('FROM ') and '/' in line.replace('--platform=linux/amd64', ''):
                    self.assertRegex(line, r'@sha256:[0-9a-f]{64} ')
        for script in ('linux.sh', 'macos.sh'):
            subprocess.run(['bash', '-n', str(nix / script)], check=True)

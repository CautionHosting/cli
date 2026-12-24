# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
"""Exercise release tooling and piped installation with real disposable GPG keys."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('gpg'), 'Requires GnuPG')
class QuickInstall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.repo = Path(tmp.name).resolve()
        keys = cls.repo / 'keyring'
        keys.mkdir(mode=0o700)
        tools = cls.repo / 'tools'
        tools.mkdir()
        cls.env = dict(os.environ, GNUPGHOME=str(keys), GPG='gpg',
                       HOME=str(cls.repo), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
                       PATH=f'{tools}:{os.environ["PATH"]}')
        for key in list(cls.env):
            if key.startswith('GIT_') and key not in ('GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM'):
                del cls.env[key]
        for key in ('MAKEFLAGS', 'MAKEOVERRIDES', 'CAUTION_CLI_GIT_SHA', 'MAKELEVEL'):
            cls.env.pop(key, None)
        cls.addClassCleanup(subprocess.run, ['gpgconf', '--kill', 'gpg-agent'], env=cls.env)
        (cls.repo / 'utils').mkdir()
        (cls.repo / 'build/release').mkdir(parents=True)
        for name in ('utils/release.py', 'build/release/sign.py', 'build/release/install.sh.in'):
            shutil.copyfile(ROOT / name, cls.repo / name)
        shutil.copyfile(ROOT / 'Makefile', cls.repo / 'Makefile')
        (cls.repo / '.gitignore').write_text('/keyring/\n/tools/\n/out/\n')
        cls.cmd('git', 'init', '-q')
        cls.cmd('git', 'add', '.')
        cls.cmd('git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                'commit', '-qm', 'fixture')
        cls.ref = cls.cmd('git', 'rev-parse', 'HEAD').stdout.strip()
        cls.env['REF'] = cls.ref
        cls.assets = cls.repo / 'out/release' / cls.ref
        cls.assets.mkdir(parents=True)
        cls.env['ASSETS'] = str(cls.assets)
        cls.cmd('gpg', '--batch', '--passphrase', '', '--quick-generate-key',
                'Test <test@example.invalid>', 'ed25519', 'cert', '1d')
        listing = cls.cmd('gpg', '--with-colons', '--list-keys').stdout
        cls.signer = next(line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:'))
        cls.cmd('gpg', '--batch', '--passphrase', '', '--quick-add-key', cls.signer, 'ed25519', 'sign', '1d')
        cls.env['NATIVE_SIGNER'] = cls.signer
        cls.cmd('make', 'quick-installer')
        cls.script = (cls.assets / 'install.sh').read_text()
        for name, text in {'uname': '''case "$1" in -s) echo "$OS";; -m) echo "$ARCH";; *) exit 1;; esac''',
                           'curl': '''set -eu
[ "$1" = -q ]
case "$*" in *"--proto =https --proto-redir =https"*) ;; *) exit 2;; esac
while [ "$1" != --output ]; do shift; done
[ "$3" = "https://git.caution.co/public/cli/releases/download/native-$REF/$2" ]
cp "$ASSETS/$2" "$2"
'''}.items():
            path = tools / name
            path.write_text('#!/bin/sh\n' + text + '\n')
            path.chmod(0o755)

    @classmethod
    def cmd(cls, *args, check=True):
        result = subprocess.run(args, cwd=cls.repo, env=cls.env, capture_output=True, text=True, timeout=25)
        if check and result.returncode:
            raise AssertionError(f'{args}: {result.stdout} {result.stderr}')
        return result

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / 'fixture home'
        self.dest = self.home / '.local/bin/caution'
        self.dest.parent.mkdir(parents=True)
        self.dest.write_bytes(b'previous')

    def bundle(self, name='caution-linux-x86_64'):
        binary = self.assets / name
        binary.write_bytes(b'fixture ' + name.encode())
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        manifest = self.assets / (name + '.manifest')
        manifest.write_text(f'{digest}  {name}  {self.ref}\n')
        signature = self.assets / (name + '.manifest.asc')
        signature.unlink(missing_ok=True)
        self.cmd('make', 'sign-native', f'NATIVE_BINARY={binary}')
        return binary, manifest, signature

    def install(self, system='Linux', arch='x86_64', script=None, success=False):
        previous = self.dest.read_bytes() if self.dest.exists() else None
        result = subprocess.run(['/bin/sh'], input=script or self.script, text=True, capture_output=True,
                                env=dict(self.env, HOME=str(self.home), OS=system, ARCH=arch,
                                         GNUPGHOME=str(self.home / '.gnupg')),
                                cwd=self.home, timeout=15)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        if not success:
            self.assertEqual(self.dest.read_bytes() if self.dest.exists() else None, previous)
        self.assertFalse(list(self.dest.parent.glob('.caution-install.*')))
        return result

    def test_first_install_does_not_touch_user_keyring_or_profile(self):
        binary, _, _ = self.bundle()
        self.dest.unlink()
        self.dest.parent.rmdir()
        self.dest.parent.parent.rmdir()
        self.install(success=True)
        self.assertEqual(self.dest.read_bytes(), binary.read_bytes())
        self.assertEqual(list(self.home.iterdir()), [self.home / '.local'])

    def test_long_home_does_not_require_a_gpg_agent_socket(self):
        # Exceed Unix socket path limits even when the test runs under /tmp.
        self.home = self.home / ('long-home-' * 12)
        self.home.mkdir()
        self.dest = self.home / '.local/bin/caution'
        binary, _, signature = self.bundle('caution-macos-arm64')
        self.install('Darwin', 'arm64', success=True)
        self.assertEqual(self.dest.read_bytes(), binary.read_bytes())
        signature.write_bytes(b'invalid')
        result = self.install('Darwin', 'arm64')
        self.assertIn('Invalid release signature', result.stderr)
        self.assertFalse((self.home / '.gnupg').exists())

    def test_all_platforms_replace_existing_binary_and_show_path(self):
        for system, os_name, arch in [('Linux', 'linux', 'x86_64'),
                                      ('Darwin', 'macos', 'x86_64'),
                                      ('Darwin', 'macos', 'arm64')]:
            with self.subTest(system=system, arch=arch):
                binary, _, _ = self.bundle(f'caution-{os_name}-{arch}')
                result = self.install(system, arch, success=True)
                self.assertEqual(self.dest.read_bytes(), binary.read_bytes())
                self.assertTrue(os.access(self.dest, os.X_OK))
                self.assertIn('PATH', result.stdout)

    def test_refuses_wrong_checksum_signature_key_commit_and_platform(self):
        binary, manifest, signature = self.bundle()
        binary.write_bytes(b'tampered')
        self.install()
        self.assertNotEqual(self.cmd('make', 'sign-native', f'NATIVE_BINARY={binary}', check=False).returncode, 0)
        binary, manifest, signature = self.bundle()
        self.install(script=self.script.replace(self.signer, 'A' * 40))
        self.install(script=self.script.replace(self.ref, '0' * 40).replace('native-$commit', 'native-' + self.ref))
        other = self.bundle('caution-macos-arm64')
        for source, dest in zip(other, (binary, manifest, signature)):
            shutil.copyfile(source, dest)
        self.install()
        signature.write_bytes(b'invalid')
        self.install()
        signature.unlink()
        self.install()

    def test_rejects_unknown_hosts_and_symlinks(self):
        for arch in ('arm64', 'aarch64'):
            result = self.install('Linux', arch)
            self.assertIn('Linux ARM64 is not available', result.stderr)
        self.install('FreeBSD')
        self.install(arch='i386')
        self.bundle()
        original = self.home / 'unrelated'
        self.dest.rename(original)
        self.dest.symlink_to(original)
        self.install()
        self.assertTrue(self.dest.is_symlink())

    def test_requires_explicit_full_fingerprint(self):
        for signer in ('', '12345678'):
            result = self.cmd('make', 'quick-installer', f'NATIVE_SIGNER={signer}', check=False)
            self.assertIn('full primary GPG fingerprint', result.stderr)

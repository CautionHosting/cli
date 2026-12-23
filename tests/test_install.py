# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Exercise the installer with fake checkouts and homes, never a real install."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "utils" / "install.sh"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cli-installer-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "checkout with spaces"
        self.home = self.root / "fake home"
        self.other = self.root / "unrelated cwd"
        (self.repo / "utils").mkdir(parents=True)
        self.home.mkdir()
        self.other.mkdir()
        self.installer = self.repo / "utils" / "install.sh"
        shutil.copyfile(INSTALLER, self.installer)
        self.env = dict(os.environ, HOME=str(self.home))

    def run_installer(self, cwd):
        return subprocess.run(
            ["/bin/bash", str(self.installer)],
            cwd=cwd,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    def write_binary(self, repo, contents):
        source = repo / "out" / "caution-linux-x86_64"
        source.parent.mkdir(parents=True)
        source.write_bytes(contents)
        return source

    def test_installs_checkout_binary_from_unrelated_cwd(self):
        contents = b"fixture binary, never executed\n"
        source = self.write_binary(self.repo, contents)
        self.write_binary(self.other, b"wrong cwd binary\n")
        result = self.run_installer(self.other)
        self.assertEqual(result.returncode, 0, result.stderr)
        installed = self.home / ".local" / "bin" / "caution"
        self.assertEqual(installed.read_bytes(), contents)
        self.assertEqual(source.read_bytes(), contents)
        self.assertTrue(os.access(installed, os.X_OK))
        self.assertIn(str(installed), result.stdout)

    def test_installs_from_checkout_cwd(self):
        contents = b"checkout fixture\n"
        self.write_binary(self.repo, contents)
        result = self.run_installer(self.repo)
        self.assertEqual(result.returncode, 0, result.stderr)
        installed = self.home / ".local" / "bin" / "caution"
        self.assertEqual(installed.read_bytes(), contents)

    def test_replaces_running_binary_without_interrupting_it(self):
        installed = self.home / ".local/bin/caution"
        installed.parent.mkdir(parents=True)
        shutil.copy(shutil.which("cat"), installed)
        self.write_binary(self.repo, b"#!/bin/sh\necho updated\n")
        with subprocess.Popen([installed], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as old:
            try:
                result = self.run_installer(self.repo)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(subprocess.check_output([installed], timeout=5), b"updated\n")
                self.assertEqual(old.communicate(b"original\n", timeout=5)[0], b"original\n")
            finally:
                if old.poll() is None:
                    old.kill()

    def test_failed_copy_preserves_install_and_removes_staging_file(self):
        installed = self.home / ".local/bin/caution"
        installed.parent.mkdir(parents=True)
        installed.write_bytes(b"original")
        self.write_binary(self.repo, b"updated")
        copy = self.other / "cp"
        copy.write_text('#!/bin/sh\necho partial > "$2"\nexit 1\n')
        copy.chmod(0o755)
        self.env["PATH"] = str(self.other) + os.pathsep + self.env["PATH"]
        result = self.run_installer(self.repo)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(installed.read_bytes(), b"original")
        self.assertEqual(list(installed.parent.iterdir()), [installed])

    def test_missing_checkout_binary_does_not_install_cwd_binary(self):
        self.write_binary(self.other, b"not the checkout binary\n")
        result = self.run_installer(self.other)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(self.repo / "out" / "caution-linux-x86_64"), result.stdout)
        self.assertIn(f'make -C "{self.repo}" build', result.stdout)
        self.assertFalse((self.home / ".local").exists())


if __name__ == "__main__":
    unittest.main()

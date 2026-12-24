# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

"""Release workflow fixtures. All Git, Docker and GPG operations are fake tools."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
REF = "a" * 40
SIGNER = "A" * 40
BINARY = "caution-linux-x86_64"
FAKE_TOOL = r'''
import hashlib, json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["TOOL_LOG"], "a") as log:
    log.write(json.dumps([name, args]) + "\n")
if name == "git":
    args = args[2:]
    if args[:2] == ["-c", "tar.umask=0022"]:
        args = args[2:]
    if args[0] == "status":
        print(os.environ.get("FIXTURE_DIRTY", ""), end="")
    elif args[0] == "rev-parse":
        if os.environ.get("FIXTURE_MISSING_COMMIT"):
            sys.exit(3)
        print("a" * 40)
    elif args[0] == "config":
        if os.environ.get("FIXTURE_NO_KEY"):
            sys.exit(1)
        print(os.environ.get("FIXTURE_SIGNER", "A" * 40))
    elif args[0] == "show":
        fields = {"--format=%an": "Fixture Author = $(never-run)",
                  "--format=%GK": "B" * 40,
                  "--format=%cI": "2026-12-08T00:00:00+00:00"}
        print(fields[args[2]])
    elif args[0] == "archive":
        assert args[-1] == "a" * 40, args
        sys.stdout.buffer.write(pathlib.Path(os.environ["FIXTURE_ARCHIVE"]).read_bytes())
    else:
        raise AssertionError(args)
elif name == "docker":
    if os.environ.get("FIXTURE_BUILD_FAIL"):
        sys.exit(9)
    assert "--no-cache" in args and "linux/amd64" in args, args
    assert "CAUTION_CLI_GIT_SHA=" + "a" * 40 in args, args
    context = pathlib.Path(args[-1])
    assert (context / "reviewed.txt").read_bytes() == b"reviewed source\n"
    assert not (context / "working-tree-only").exists()
    dest = pathlib.Path(args[args.index("--output") + 1].split("dest=", 1)[1])
    dest.mkdir(parents=True)
    (dest / "caution").write_bytes(os.environ.get("FIXTURE_BINARY", "fixture binary").encode())
elif name == "gpg":
    if "--list-secret-keys" in args:
        print("sec:::::::::")
        print("fpr:::::::::" + os.environ.get("FIXTURE_SIGNER", "A" * 40) + ":")
        print("ssb:::::::::")
        print("fpr:::::::::" + "F" * 40 + ":")
        if os.environ.get("FIXTURE_AMBIGUOUS_KEY"):
            print("sec:::::::::\nfpr:::::::::" + "C" * 40 + ":")
    elif "--detach-sign" in args:
        if os.environ.get("FIXTURE_SIGN_FAIL"):
            sys.exit(7)
        manifest = pathlib.Path(args[-1]).read_bytes()
        signature = {"digest": hashlib.sha256(manifest).hexdigest(),
                     "primary": os.environ.get("FIXTURE_ACTUAL_SIGNER", args[args.index("--local-user") + 1]),
                     "signer": "F" * 40}
        pathlib.Path(args[args.index("--output") + 1]).write_text(json.dumps(signature))
    elif "--verify" in args:
        expected = hashlib.sha256(pathlib.Path(args[-1]).read_bytes()).hexdigest()
        signature = json.loads(pathlib.Path(args[-2]).read_text())
        if signature["digest"] != expected:
            sys.exit(8)
        status_mode = os.environ.get("FIXTURE_STATUS", "normal")
        status = ("[GNUPG:] VALIDSIG " + signature["signer"] +
                  " 2026-12-08 1 0 4 0 1 10 00 " + signature["primary"])
        if status_mode == "missing":
            print("[GNUPG:] GOODSIG untrusted-key-id Fixture UID")
        elif status_mode == "malformed":
            print("[GNUPG:] VALIDSIG " + signature["primary"])
        elif status_mode == "primary-only":
            print("[GNUPG:] VALIDSIG " + signature["primary"] + " 2026-12-08 1 0 4 0 1 10 00")
        else:
            print(status)
            if status_mode == "duplicate":
                print(status)
    else:
        raise AssertionError(args)
else:
    raise AssertionError(name)
'''


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cli-release-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "checkout with spaces"
        (self.repo / "utils").mkdir(parents=True)
        shutil.copyfile(ROOT / "utils/release.py", self.repo / "utils/release.py")
        (self.repo / "working-tree-only").write_text("must not enter build")
        self.bin = self.root / "fake tools"
        self.bin.mkdir()
        for name in ("git", "docker", "gpg"):
            path = self.bin / name
            path.write_text(f"#!{sys.executable}\n" + FAKE_TOOL)
            path.chmod(0o755)
        self.archive = self.root / "reviewed.tar"
        self.write_archive()
        self.bundle = self.repo / "out" / "release with spaces"
        self.log = self.root / "tool log.jsonl"
        self.env = dict(os.environ, PATH=str(self.bin), HOME=str(self.root / "fake home"),
                        TOOL_LOG=str(self.log), FIXTURE_ARCHIVE=str(self.archive),
                        RELEASE_DIR=str(self.bundle), PYTHONDONTWRITEBYTECODE="1")
        for key in ("CAUTION_CLI_GIT_SHA", "SOURCE_DATE_EPOCH", "GPG", "DOCKER"):
            self.env.pop(key, None)

    def write_archive(self, extra=None):
        files = {"Cargo.toml": b'[package]\nname = "cli"\nversion = "0.2.5"\n',
                 "Cargo.lock": b"fixture locked dependencies\n",
                 "Containerfile": b"FROM scratch\n", "reviewed.txt": b"reviewed source\n"}
        files.update(extra or {})
        with tarfile.open(self.archive, "w", format=tarfile.PAX_FORMAT) as archive:
            for name, contents in files.items():
                member = tarfile.TarInfo("caution-cli/" + name)
                member.size = len(contents)
                member.mtime = 1
                member.mode = 0o644
                archive.addfile(member, io.BytesIO(contents))

    def command(self, command, success=True, **overrides):
        result = subprocess.run([sys.executable, "-B", str(self.repo / "utils/release.py"), command],
                                cwd=self.root, env=dict(self.env, **overrides), capture_output=True,
                                text=True, check=False, timeout=10)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def calls(self, name):
        if not self.log.exists():
            return []
        return [args for tool, args in map(json.loads, self.log.read_text().splitlines()) if tool == name]

    def release_and_sign(self):
        self.command("release")
        self.command("sign")

    def rehash_metadata(self):
        path = self.bundle / "manifest.txt"
        lines = path.read_text().splitlines()
        checksum = hashlib.sha256((self.bundle / "release.env").read_bytes()).hexdigest()
        path.write_text("\n".join(checksum + "  release.env" if line.endswith("  release.env") else line
                                  for line in lines) + "\n")

    def test_release_paths_identity_archive_and_determinism(self):
        self.command("release")
        metadata = (self.bundle / "release.env").read_text()
        for expected in ("VERSION=0.2.5", "GIT_REF=" + REF, "GIT_PUBKEY=" + "B" * 40,
                         "GIT_AUTHOR=Fixture Author = $(never-run)", "SOURCE_DATE_EPOCH=1"):
            self.assertIn(expected, metadata)
        self.assertEqual(gzip.decompress((self.bundle / "source.tar.gz").read_bytes()), self.archive.read_bytes())
        second = self.repo / "out" / "second release"
        self.command("release", RELEASE_DIR=str(second))
        for name in ("source.tar.gz", "release.env", "manifest.txt"):
            self.assertEqual((self.bundle / name).read_bytes(), (second / name).read_bytes())
        self.assertEqual((self.bundle / BINARY).stat().st_mode & 0o777, 0o755)
        self.assertEqual(len(self.calls("docker")), 2)

    def test_relocated_recipe_preserves_the_historical_bundle_asset(self):
        recipe = b"FROM scratch AS export\n"
        self.write_archive({"build/stagex/Containerfile": recipe})
        self.release_and_sign()
        self.command("reproduce")
        self.assertEqual((self.bundle / "Containerfile").read_bytes(), recipe)
        for args in self.calls("docker"):
            self.assertTrue(args[args.index("-f") + 1].endswith("/build/stagex/Containerfile"))

    def test_dirty_checkout_wrong_identity_and_wrong_epoch_fail_before_build(self):
        for overrides in ({"FIXTURE_DIRTY": " M reviewed.txt"},
                          {"CAUTION_CLI_GIT_SHA": "b" * 40}, {"SOURCE_DATE_EPOCH": "2"}):
            with self.subTest(overrides=overrides):
                self.command("release", False, **overrides)
        self.assertFalse(self.calls("docker"))
        self.assertFalse(self.bundle.exists())

    def test_existing_release_and_failed_build_preserve_outputs(self):
        self.command("release", False, FIXTURE_BUILD_FAIL="1")
        self.assertFalse(self.bundle.exists())
        self.command("release")
        original = (self.bundle / "manifest.txt").read_bytes()
        self.command("release", False)
        self.assertEqual((self.bundle / "manifest.txt").read_bytes(), original)
        self.assertEqual(len(self.calls("docker")), 2)

    def test_signatures_use_full_primary_fingerprint_and_never_overwrite(self):
        self.release_and_sign()
        first = self.bundle / f"manifest.{SIGNER}.asc"
        original = first.read_bytes()
        self.command("sign", False)
        self.command("sign", FIXTURE_SIGNER="C" * 40)
        self.assertEqual(first.read_bytes(), original)
        self.assertEqual(len(list(self.bundle.glob("manifest.*.asc"))), 2)
        before = len([args for args in self.calls("gpg") if "--verify" in args])
        self.command("verify")
        self.assertEqual(len([args for args in self.calls("gpg") if "--verify" in args]) - before, 2)

    def test_verify_binds_primary_fingerprint_not_renamed_or_subkey_fingerprint(self):
        self.release_and_sign()
        original = self.bundle / f"manifest.{SIGNER}.asc"
        for fingerprint in ("C" * 40, "F" * 40):
            renamed = self.bundle / f"manifest.{fingerprint}.asc"
            original.rename(renamed)
            result = self.command("verify", False)
            self.assertIn("primary fingerprint does not match", result.stderr)
            renamed.rename(original)
        self.command("verify")  # A real signing subkey is distinct from its primary key.
        self.command("verify", FIXTURE_STATUS="primary-only")

    def test_verify_fails_closed_without_one_well_formed_validsig(self):
        self.release_and_sign()
        for mode in ("missing", "malformed", "duplicate"):
            with self.subTest(mode=mode):
                self.command("verify", False, FIXTURE_STATUS=mode)

    def test_sign_verifies_actual_primary_before_publishing_scoped_signature(self):
        self.command("release")
        result = self.command("sign", False, FIXTURE_ACTUAL_SIGNER="C" * 40)
        self.assertIn("primary fingerprint does not match", result.stderr)
        self.assertFalse(list(self.bundle.glob("manifest.*.asc")))

    def test_sign_failure_missing_key_and_ambiguous_key_publish_nothing(self):
        self.command("release")
        for overrides in ({"FIXTURE_SIGN_FAIL": "1"}, {"FIXTURE_NO_KEY": "1"},
                          {"FIXTURE_AMBIGUOUS_KEY": "1"}):
            with self.subTest(overrides=overrides):
                self.command("sign", False, **overrides)
        self.assertFalse(list(self.bundle.glob("manifest.*.asc")))

    def test_verify_requires_signatures_and_rejects_tampered_binary(self):
        self.command("release")
        self.command("verify", False)
        self.command("sign")
        (self.bundle / BINARY).write_bytes(b"tampered")
        result = self.command("verify", False)
        self.assertIn("does not match " + BINARY, result.stderr)

    def test_all_signatures_must_verify(self):
        self.release_and_sign()
        self.command("sign", FIXTURE_SIGNER="C" * 40)
        (self.bundle / ("manifest." + "C" * 40 + ".asc")).write_text("invalid signature")
        self.command("verify", False)

    def test_metadata_only_verification_and_exact_commit_reproduction(self):
        self.release_and_sign()
        for name in (BINARY, "source.tar.gz", "Cargo.lock", "Containerfile"):
            (self.bundle / name).unlink()
        self.assertIn("metadata only", self.command("verify").stdout)
        result = self.command("reproduce", CAUTION_CLI_GIT_SHA="d" * 40)
        self.assertIn("Reproduction successful", result.stdout)
        self.assertFalse((self.bundle / BINARY).exists())
        self.assertEqual(len(self.calls("docker")), 2)

    def test_reproduce_fails_for_mismatch_missing_commit_and_unsigned_metadata(self):
        self.command("release")
        self.command("reproduce", False)
        self.command("sign")
        self.command("reproduce", False, FIXTURE_MISSING_COMMIT="1")
        result = self.command("reproduce", False, FIXTURE_BINARY="different build")
        self.assertIn("Reproduction mismatch", result.stderr)
        self.assertEqual((self.bundle / BINARY).read_bytes(), b"fixture binary")

    def test_metadata_is_literal_data_and_rejects_unknown_or_duplicate_fields(self):
        self.release_and_sign()
        self.command("reproduce")
        self.assertFalse((self.repo / "never-run").exists())
        original = (self.bundle / "release.env").read_text()
        for suffix in ("VERSION=evil\n", "EVIL=$(touch never-run)\n"):
            (self.bundle / "release.env").write_text(original + suffix)
            self.rehash_metadata()
            result = self.command("sign", False)
            self.assertIn("Malformed release.env", result.stderr)

    def test_reproduction_regenerates_signed_identity_from_reviewed_local_commit(self):
        self.command("release")
        metadata = self.bundle / "release.env"
        original = metadata.read_text()
        for field, replacement in (("VERSION", "9.9.9"), ("GIT_AUTHOR", "False Author"),
                                   ("GIT_PUBKEY", "D" * 40),
                                   ("GIT_TIMESTAMP", "2000-01-01T00:00:00+00:00")):
            with self.subTest(field=field):
                lines = [field + "=" + replacement if line.startswith(field + "=") else line
                         for line in original.splitlines()]
                metadata.write_text("\n".join(lines) + "\n")
                self.rehash_metadata()
                signature = self.bundle / f"manifest.{SIGNER}.asc"
                if signature.exists():
                    signature.unlink()
                self.command("sign")
                self.command("verify")  # It really is signed, internally consistent metadata.
                result = self.command("reproduce", False)
                self.assertIn("Reproduction mismatch", result.stderr)

    def test_manifest_rejects_paths_and_duplicate_entries(self):
        self.command("release")
        path = self.bundle / "manifest.txt"
        original = path.read_text()
        for text in (original + original.splitlines()[0] + "\n", original.replace(BINARY, "../outside")):
            path.write_text(text)
            self.assertIn("Malformed manifest", self.command("verify", False).stderr)

    def test_archive_rejects_traversal_before_docker(self):
        self.write_archive({"../../escape": b"must not write"})
        self.assertIn("unsafe source archive", self.command("release", False).stderr)
        self.assertFalse(self.calls("docker"))
        self.assertFalse((self.root / "escape").exists())

    def test_makefile_keeps_public_aliases(self):
        makefile = (ROOT / "Makefile").read_text()
        for target in ("release release-cli:", "sign sign-cli:", "verify verify-cli:",
                       "reproduce reproduce-cli:", "build-cli-host: build-host",
                       "build-cli: build-stagex", "install-cli install-cli-host: install"):
            self.assertIn(target, makefile)


if __name__ == "__main__":
    unittest.main()

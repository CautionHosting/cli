# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
"""Exercise the release coordinator without contacting a builder or publishing."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import test_build_native as fixtures
import test_quick_install

ROOT = Path(__file__).resolve().parents[1]
with mock.patch.object(sys, 'path', [str(ROOT / 'build/release'), *sys.path]):
    import pipeline
    import publish

REF = fixtures.REF


class FakeForgejo:
    def __init__(self):
        self.item = None
        self.files = {}
        self.interrupt = True
        self.tag = None

    def request(self, method, path, data=None, asset=None, optional=False):
        if path == '/git/commits/' + REF:
            return {'sha': REF}
        if path.startswith('/tags/'):
            return self.tag
        if path.startswith('/releases/tags/'):
            return self.item
        if path == '/releases' and method == 'POST':
            assert self.item is None and data['draft'] and data['target_commitish'] == REF
            self.item = dict(data, id=1, assets=[])
        elif path == '/releases/1' and method == 'PATCH':
            assert self.item['draft'] and not data['draft'] and len(self.files) == 9
            self.item.update(data)
            self.tag = {'commit': {'sha': REF}}
        elif path.startswith('/releases/1/assets?name=') and method == 'POST':
            assert self.item['draft'] and asset.name not in self.files
            if len(self.files) == 2 and self.interrupt:
                self.interrupt = False
                raise ConnectionError('interrupted')
            self.files[asset.name] = asset.read_bytes()
            info = dict(name=asset.name, size=len(self.files[asset.name]), id=len(self.files))
            self.item['assets'].append(info)
            return info
        else:
            assert path == '/releases/1' and method == 'GET'
        return self.item


@unittest.skipUnless(shutil.which('gpg'), 'Requires GnuPG')
class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse the disposable signing key setup, never the developer's key.
        class Keys(test_quick_install.QuickInstall):
            pass
        cls.keys = Keys
        cls.addClassCleanup(Keys.doClassCleanups)
        Keys.setUpClass()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / REF
        self.config = {'builders': {'macos': 'mac'}, 'website': {'host': 'web', 'directory': '/site'},
                       'release': {'signer': self.keys.signer, 'token_file': 'unused'}}
        self.api = FakeForgejo()
        self.deployed = None
        self.built = []
        self.downloads = self.root / 'downloads'
        self.downloads.mkdir()
        self.patch(mock.patch.dict(os.environ, dict(self.keys.env, ASSETS=str(self.downloads), REF=REF)))
        self.patch(mock.patch.object(pipeline.release, 'check_release', return_value=REF))
        self.patch(mock.patch.object(pipeline.release, 'archive_source', return_value=b'archive'))
        self.patch(mock.patch.object(pipeline.release, 'extract_source'))
        self.patch(mock.patch.object(pipeline.build, 'compile_target', side_effect=self.linux))
        self.patch(mock.patch.object(pipeline, 'ssh', side_effect=self.ssh))
        self.patch(mock.patch.object(publish, 'Forgejo', return_value=self.api))
        self.patch(mock.patch.object(publish, 'public_digest', side_effect=self.download))
        self.approve = self.patch(mock.patch('builtins.input', return_value=REF[:12]))
        real_run = pipeline.release.run

        def run(args, **kwargs):
            if args == ['/bin/sh']:
                kwargs['env'].update(ASSETS=str(self.downloads), REF=REF)
            if args == ['make', 'test'] or args[0] == '/bin/bash':
                return
            return real_run(args, **kwargs)
        self.patch(mock.patch.object(pipeline.release, 'run', side_effect=run))

    def patch(self, patch):
        self.addCleanup(patch.stop)
        return patch.start()

    def linux(self, target, source, work, ref):
        self.assertEqual((target, ref), ('linux-amd64', REF))
        self.built.append(target)
        path = work / 'caution'
        path.write_bytes(fixtures.elf())
        path.chmod(0o755)
        return path

    def ssh(self, host, script, *args, input, stdout=None):
        if host == 'web':
            self.assertEqual(script, 'deploy.sh')
            self.assertEqual(args, ('/site', 'absent', publish.sha(input)))
            self.assertFalse(self.api.item['draft'])
            self.deployed = input
            return
        self.assertEqual((host, script, input), ('mac', 'remote-mac.sh', b'archive'))
        self.built.append(args[1])
        data = fixtures.macho(arm=args[1].startswith('aarch64'))
        stdout.write((' '.join((*args, publish.sha(data))) + '\n').encode() + data)

    def download(self, url, allow_missing=False):
        if url == publish.SITE:
            return publish.sha(self.deployed) if self.deployed else 'absent'
        name = url.split('/')[-1]
        data = self.api.files[name]
        (self.downloads / name).write_bytes(data)
        return publish.sha(data)

    def execute(self, dry=False, resume=False):
        pipeline.run(self.config, REF, self.directory, dry, resume)

    def test_dry_run_resume_upload_and_verify_real_signatures_and_installs(self):
        self.execute(dry=True)
        self.assertEqual(self.built, ['linux-amd64', 'x86_64-apple-darwin', 'aarch64-apple-darwin'])
        self.assertFalse(list(self.directory.glob('*.asc')))
        self.assertIsNone(self.api.item)
        self.approve.assert_not_called()
        with self.assertRaisesRegex(ConnectionError, 'interrupted'):
            self.execute(resume=True)
        self.assertTrue(self.api.item['draft'])
        self.assertIsNone(self.deployed)
        self.execute(resume=True)
        self.assertEqual(len(self.built), 3)
        self.assertEqual(len(self.api.files), 9)
        self.assertEqual(self.deployed, (self.directory / 'install.sh').read_bytes())
        self.assertIn(REF.encode(), self.deployed)

    def test_resume_rejects_changed_artifacts_before_signing(self):
        self.execute(dry=True)
        with (self.directory / 'caution-macos-arm64').open('ab') as out:
            out.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'Changed artifact'):
            self.execute(resume=True)
        self.approve.assert_not_called()

    def test_no_deployment_on_bad_hosted_digest(self):
        self.api.interrupt = False
        with mock.patch.object(publish, 'public_digest', return_value='wrong'):
            with self.assertRaisesRegex(ValueError, 'Hosted bytes differ'):
                self.execute()
        self.assertIsNone(self.deployed)

    def test_resume_rejects_replaced_draft_attachment(self):
        with self.assertRaises(ConnectionError):
            self.execute()
        self.api.item['assets'][0]['id'] = 999
        with self.assertRaisesRegex(ValueError, 'Unexpected or missing'):
            self.execute(resume=True)
        self.assertTrue(self.api.item['draft'])
        self.assertIsNone(self.deployed)

    def test_approval_required(self):
        self.approve.return_value = ''
        with self.assertRaisesRegex(ValueError, 'cancelled'):
            self.execute()
        self.assertIsNone(self.api.item)
        self.assertFalse(list(self.directory.glob('*.asc')))


class SafetyTests(unittest.TestCase):
    def test_forgejo_upload_uses_multipart_and_refuses_redirects(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / 'token'
            token.write_text('fixturetoken')
            token.chmod(0o644)
            with self.assertRaisesRegex(ValueError, 'private'):
                publish.Forgejo(token)
            token.chmod(0o600)
            api = publish.Forgejo(token)
            asset = Path(tmp) / 'fixture.asc'
            asset.write_bytes(b'fixture signature')
            with mock.patch.object(publish.http.client, 'HTTPSConnection') as connect:
                client = connect.return_value
                response = client.getresponse.return_value
                response.status = 201
                response.read.return_value = b'{"id": 42}'
                result = api.request('POST', '/releases/1/assets?name=fixture.asc', asset=asset)
                self.assertEqual(result['id'], 42)
                method, url, body, headers = client.request.call_args.args
                self.assertEqual(method, 'POST')
                self.assertEqual(url, '/api/v1/repos/public/cli/releases/1/assets?name=fixture.asc')
                self.assertIn(b'name="attachment"; filename="fixture.asc"', body)
                self.assertIn(asset.read_bytes(), body)
                self.assertEqual(headers['Authorization'], 'token fixturetoken')
                self.assertNotIn(b'fixturetoken', body)
                response.status = 307
                with self.assertRaisesRegex(ValueError, '307'):
                    api.request('GET', '/releases/1')
                self.assertEqual(connect.call_count, 2)

    def test_existing_tag_rejected(self):
        api = FakeForgejo()
        api.tag = {'commit': {'sha': REF}}
        with self.assertRaisesRegex(ValueError, 'already exists'):
            publish.publish(api, REF, [], {}, lambda: None)
        self.assertIsNone(api.item)

    def test_wrong_mac_receipt(self):
        def wrong(*args, **kwargs):
            kwargs['stdout'].write(b'wrong commit\n' + fixtures.macho())
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(pipeline, 'ssh', side_effect=wrong):
            with self.assertRaisesRegex(ValueError, 'Invalid build receipt'):
                pipeline.mac_build('mac', 'macos-amd64', b'archive', REF, Path(tmp) / 'mac')

    def test_site_rollback_and_stale_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, body in [('flock', 'exit 0'), ('sha256sum', 'exec shasum -a 256 "$@"'),
                               ('curl', 'exit 1')]:
                tool = root / name
                tool.write_text('#!/bin/sh\n' + body + '\n')
                tool.chmod(0o755)
            current = root / 'install.sh'
            current.write_bytes(b'old')
            def deploy():
                return subprocess.run(['bash', str(pipeline.HERE / 'deploy.sh'), tmp,
                                       publish.sha(b'old'), publish.sha(b'new')], input=b'new',
                                      env=dict(os.environ, PATH=tmp + ':' + os.environ['PATH']),
                                      capture_output=True)
            result = deploy()
            self.assertIn(b'restored previous installer', result.stderr)
            self.assertEqual(current.read_bytes(), b'old')
            (root / 'curl').write_text('#!/bin/sh\nfor dest do :; done\ncp install.sh "$dest"\n')
            self.assertEqual(deploy().returncode, 0)
            self.assertEqual(current.read_bytes(), b'new')
            current.write_bytes(b'newer')
            self.assertNotEqual(deploy().returncode, 0)
            self.assertEqual(current.read_bytes(), b'newer')

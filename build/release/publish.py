# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
"""Forgejo draft uploads and promotion of a verified quick installer."""

import hashlib
import http.client
import json
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile

import release

HOST = 'git.caution.co'
REPO = '/public/cli'
SITE = 'https://caution.co/install.sh'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Forgejo:
    def __init__(self, token_file):
        path = Path(token_file).expanduser()
        if not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise ValueError('Use a private Forgejo token file (chmod 600)')
        self.token = path.read_text().strip()
        if not self.token or not self.token.isalnum():
            raise ValueError('Expected a Forgejo access token')

    def request(self, method, path, data=None, asset=None, optional=False):
        # Only send credentials to the configured API origin. Never follow redirects.
        headers = {'Authorization': 'token ' + self.token}
        body = None
        if asset is not None:
            boundary = secrets.token_hex(24)
            headers['Content-Type'] = f'multipart/form-data; boundary={boundary}'
            body = (f'--{boundary}\r\nContent-Disposition: form-data; name="attachment"; '
                    f'filename="{asset.name}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()
            body += asset.read_bytes() + f'\r\n--{boundary}--\r\n'.encode()
        elif data is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(data).encode()
        connection = http.client.HTTPSConnection(HOST, timeout=180)
        try:
            connection.request(method, '/api/v1/repos' + REPO + path, body, headers)
            response = connection.getresponse()
            if optional and response.status == 404:
                return None
            if response.status not in (200, 201):
                raise ValueError(f'Forgejo {method} {path} failed (HTTP {response.status})')
            return json.load(response)
        finally:
            connection.close()


def public_digest(url, allow_missing=False):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'download'
        status = release.run(['curl', '-qsSL', '--proto', '=https', '--proto-redir', '=https',
                              '--connect-timeout', '20', '--max-time', '300', '-o', str(path),
                              '-w', '%{http_code}', url], stdout=subprocess.PIPE, text=True).stdout
        if allow_missing and status == '404':
            return 'absent'
        if status != '200':
            raise ValueError(f'Public download failed: {url} (HTTP {status})')
        return release.digest(path)


def publish(api, ref, assets, state, save):
    """Continue only our own draft. Never edit a public release or replace an asset."""
    tag = 'native-' + ref
    if 'release_id' not in state:
        if (api.request('GET', '/tags/' + tag, optional=True) is not None or
                api.request('GET', '/releases/tags/' + tag, optional=True) is not None):
            raise ValueError('Tag or release already exists outside this run')
        draft = api.request('POST', '/releases', {
            'tag_name': tag, 'target_commitish': ref, 'draft': True,
            'name': 'Caution CLI ' + ref[:12],
            'body': f'Linux x86_64 and macOS x86_64/arm64. OpenPGP signer: {state["signer"]}.',
        })
        state.update(release_id=int(draft['id']), uploaded={})
        save()
    endpoint = '/releases/' + str(int(state['release_id']))

    def inspect():
        item = api.request('GET', endpoint)
        if item['tag_name'] != tag or item['target_commitish'] != ref:
            raise ValueError('Forgejo release identity changed')
        remote = item['assets'] or []
        found = {a['name']: a['id'] for a in remote}
        if len(found) != len(remote) or found != state['uploaded']:
            raise ValueError('Unexpected or missing Forgejo assets. Inspect the release before retrying.')
        return item['draft']

    if inspect():
        for path in assets:
            if release.digest(path) != state['signed'][path.name]:
                raise ValueError(f'Asset changed before upload: {path.name}')
            if path.name in state['uploaded']:
                continue
            print('Uploading', path.name, flush=True)
            result = api.request('POST', endpoint + '/assets?name=' + path.name, asset=path)
            if result['name'] != path.name or result['size'] != path.stat().st_size:
                raise ValueError('Unexpected Forgejo attachment')
            state['uploaded'][path.name] = result['id']
            save()
        if not inspect():
            raise ValueError('Draft published concurrently')
        api.request('PATCH', endpoint, {'draft': False, 'tag_name': tag, 'target_commitish': ref})
    if inspect() or set(state['uploaded']) != {path.name for path in assets}:
        raise ValueError('Incomplete published release')
    if api.request('GET', '/tags/' + tag)['commit']['sha'] != ref:
        raise ValueError('Published tag points at the wrong commit')
    for path in assets:
        url = f'https://{HOST}{REPO}/releases/download/{tag}/{path.name}'
        if public_digest(url) != state['signed'][path.name]:
            raise ValueError(f'Hosted bytes differ for {path.name}')

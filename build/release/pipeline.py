#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
"""Orchestrate one immutable three-platform release from Linux x86_64."""

import fcntl
import http.client
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile

import build
import publish
import sign

release = build.release

HERE = Path(__file__).resolve().parent
MATRIX = ('linux-amd64', 'macos-amd64', 'macos-arm64')


def flag(name):
    value = os.getenv(name, '0')
    if value not in ('0', '1'):
        raise ValueError(f'{name} must be 0 or 1')
    return value == '1'


def ssh(host, script, *args, **kwargs):
    if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.@-]*', host):
        raise ValueError('Expected an SSH alias or user@host')
    command = shlex.join(['/bin/bash', '-c', (HERE / script).read_text(), script, *args])
    return release.run(['ssh', '-T', '-a', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
                        '-oConnectTimeout=20', host, command], **kwargs)


def mac_build(host, target, archive, ref, binary):
    _, triple = build.native_target(*build.TARGETS[target])
    source_sha = publish.sha(archive)
    with tempfile.TemporaryFile() as output:
        ssh(host, 'remote-mac.sh', ref, triple, source_sha, input=archive, stdout=output)
        output.seek(0)
        receipt = output.readline(512)
        with binary.open('xb') as dest:
            shutil.copyfileobj(output, dest)
    expected = f'{ref} {triple} {source_sha} {release.digest(binary)}\n'.encode()
    if receipt != expected:
        raise ValueError(f'Invalid build receipt from {host} for {target}')
    binary.chmod(0o755)


def prepare(directory, state, save, archive):
    ref = state['ref']
    binaries = []
    for target in MATRIX:
        system, machine = build.TARGETS[target]
        name, _ = build.native_target(system, machine)
        binary = directory / name
        manifest = directory / (name + '.manifest')
        if target not in state['hashes']:
            print('Building', target, flush=True)
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                work = Path(tmp)
                product = work / name
                if system == 'Linux':
                    source = release.extract_source(archive, work)
                    product = build.compile_target(target, source, work, ref)
                else:
                    mac_build(state['mac'], target, archive, ref, product)
                build.validate_executable(product, system, machine)
                os.link(product, binary)
            state['hashes'][target] = release.digest(binary)
            save()
        build.validate_executable(binary, system, machine)
        digest = release.digest(binary)
        if digest != state['hashes'][target]:
            raise ValueError(f'Changed artifact: {binary}')
        expected = f'{digest}  {name}  {ref}\n'.encode()
        if not manifest.exists():
            with manifest.open('xb') as dest:
                dest.write(expected)
        if manifest.is_symlink() or manifest.read_bytes() != expected:
            raise ValueError(f'Invalid manifest for {name}')
        if system == 'Linux':
            with tempfile.TemporaryDirectory() as home:
                release.run(['/bin/bash', str(HERE / 'static-smoke.sh'), str(binary), ref,
                             str(release.ROOT / 'tests/fixtures/imported-v0.json')],
                            env={'HOME': home, 'PATH': os.environ['PATH']})
        binaries.append(binary)
    return binaries


def sign_assets(binaries, ref, signer):
    assets = []
    for binary in binaries:
        manifest = binary.with_name(binary.name + '.manifest')
        signature = manifest.with_suffix('.manifest.asc')
        if not signature.exists():
            sign.sign(binary, ref, signer)
        if signature.is_symlink():
            raise ValueError('Unexpected symlink for signature')
        release.verify_signature(signature, manifest, signer)
        expected = f'{release.digest(binary)}  {binary.name}  {ref}\n'.encode()
        if manifest.read_bytes() != expected:
            raise ValueError('Signed manifest no longer matches the artifact')
        assets.extend([binary, manifest, signature])
    return assets


def check_installer(script, binaries):
    # Exercise the actual HTTPS downloads for every platform. Never execute
    # a downloaded executable on the signing host.
    for target, binary in zip(MATRIX, binaries):
        system, machine = build.TARGETS[target]
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            uname = home / 'uname'
            uname.write_text(f'#!/bin/sh\ncase "$1" in -s) echo {system};; -m) echo {machine};; *) exit 1;; esac\n')
            uname.chmod(0o755)
            release.run(['/bin/sh'], input=script, cwd=home, timeout=960,
                        env={'HOME': tmp, 'PATH': tmp + ':' + os.environ['PATH']})
            installed = home / '.local/bin/caution'
            if not os.access(installed, os.X_OK) or release.digest(installed) != release.digest(binary):
                raise ValueError(f'Failed hosted installation for {target}')


def run(config, ref, directory, dry, resume):
    if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', ref):
        raise ValueError('Invalid release commit')
    archive = release.archive_source(ref)
    identity = {'ref': ref, 'source': publish.sha(archive), 'mac': config['builders']['macos']}
    checkpoint = directory / 'release.json'
    if checkpoint.is_symlink():
        raise ValueError('Refusing symlinked release checkpoint')
    if resume:
        state = json.loads(checkpoint.read_text())
        if any(state[k] != v for k, v in identity.items()):
            raise ValueError('Resume requires the original source and Mac builder')
    else:
        if directory.exists():
            raise ValueError(f'{directory} already exists. Use RESUME=1 for a previous release-all run.')
        directory.mkdir(mode=0o700)
        state = dict(identity, hashes={})

    def save():
        with tempfile.NamedTemporaryFile('w', dir=directory, delete=False) as out:
            json.dump(state, out, sort_keys=True, indent=2)
        os.replace(out.name, checkpoint)

    def check_head():
        if release.check_release() != ref:
            raise ValueError('Checkout changed during release')

    save()
    release.run(['make', 'test'])
    check_head()
    binaries = prepare(directory, state, save, archive)
    check_head()
    for path in binaries:
        print(path.name, release.digest(path))
    if dry:
        print('Dry run complete. No release signatures, uploads or deployment.')
        return

    signer = config['release']['signer'].upper()
    if not re.fullmatch(r'[0-9A-F]{40}|[0-9A-F]{64}', signer):
        raise ValueError('Expected an approved primary GPG fingerprint')
    site = {key: config['website'][key] for key in ('host', 'directory')}
    if not Path(site['directory']).is_absolute():
        raise ValueError('Set an absolute website directory')
    api = publish.Forgejo(config['release']['token_file'])
    if api.request('GET', '/git/commits/' + ref)['sha'] != ref:
        raise ValueError('Commit unavailable on Forgejo')
    if 'signer' not in state:
        state.update(signer=signer, website=site, previous=publish.public_digest(publish.SITE, True))
        save()
    if state['signer'] != signer or state['website'] != site:
        raise ValueError('Resume requires the original signer and website')
    print(f'Commit {ref}\nMac builder {state["mac"]}\nArchive SHA-256 {state["source"]}\n'
          f'Signer {signer}\nPublish native-{ref} to {publish.HOST}{publish.REPO} and '
          f'deploy {publish.SITE} via {site["host"]}:{site["directory"]}')
    if input(f'Type {ref[:12]} to approve signing and publication: ') != ref[:12]:
        raise ValueError('Release cancelled')
    check_head()
    for target, path in zip(MATRIX, binaries):
        if release.digest(path) != state['hashes'][target]:
            raise ValueError(f'Artifact changed after review: {path.name}')
    assets = sign_assets(binaries, ref, signer)
    with tempfile.TemporaryDirectory() as tmp:
        sign.render(Path(tmp), ref, signer)
        script = (Path(tmp) / 'install.sh').read_bytes()
    installer = directory / 'install.sh'
    if not installer.exists():
        with installer.open('xb') as dest:
            dest.write(script)
    if installer.is_symlink() or installer.read_bytes() != script:
        raise ValueError('Installer differs from reviewed source or pinned key')
    hashes = {path.name: release.digest(path) for path in [*assets, installer]}
    if 'signed' in state and state['signed'] != hashes:
        raise ValueError('Signed files changed since the previous publication attempt')
    state['signed'] = hashes
    save()
    check_head()
    publish.publish(api, ref, assets, state, save)
    check_installer(script, binaries)
    check_head()
    ssh(site['host'], 'deploy.sh', site['directory'], state['previous'], publish.sha(script), input=script)
    if publish.public_digest(publish.SITE) != publish.sha(script):
        raise ValueError('Public installer differs after deployment. Check the website and caches.')
    print('Verified release', ref, 'at', publish.SITE)


def main():
    if sys.version_info < (3, 11):
        raise ValueError('release-all requires Python 3.11+')
    import tomllib
    os.chdir(release.ROOT)
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        raise ValueError('Run release-all on Linux x86_64')
    ref = release.check_release()
    config = tomllib.loads(Path(os.getenv('RELEASE_CONFIG', '~/.config/caution/release.toml'))
                           .expanduser().read_text())
    root = release.ROOT / 'out/release'
    if root.parent.is_symlink() or root.is_symlink() or (root / ref).is_symlink():
        raise ValueError('Refusing symlinked release directory')
    root.mkdir(exist_ok=True, parents=True)
    with (root / '.release.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(config, ref, root / ref, flag('DRY_RUN'), flag('RESUME'))


if __name__ == '__main__':
    try:
        main()
    except (OSError, EOFError, ValueError, KeyError, tarfile.TarError, http.client.HTTPException,
            subprocess.SubprocessError) as error:
        sys.exit(f'Release failed: {error}')

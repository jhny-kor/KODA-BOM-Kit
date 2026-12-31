#!/usr/bin/env python3
"""Keep the verified GitHub release in this checkout's dist directory."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

VERSION = r'(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}'
PACKAGE = re.compile(
    rf'koda-bom-linux-amd64-({VERSION})-[0-9]{{8}}T[0-9]{{6}}Z-[a-f0-9]{{12}}'
    r'(?:-verified)?(\.tar\.gz(?:\.sha256|\.verification\.json)?)?'
)


def version(text):
    return tuple(map(int, text.split('.')))


def digest(path):
    sha = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(block)
    return sha.hexdigest()


def latest_release():
    return json.loads(subprocess.check_output([
        'gh', 'api', 'repos/jhny-kor/KODA-BOM-Kit/releases/latest'
    ], timeout=30))


def verified(folder, tag, assets):
    archives = [name for name in assets if PACKAGE.fullmatch(name)
                and name.endswith('.tar.gz') and name.startswith('koda-bom-linux-amd64-' + tag[1:] + '-')]
    if len(archives) != 1:
        return False
    archive = folder / archives[0]
    checksum = folder / (archive.name + '.sha256')
    for file in (checksum, archive):
        if file.is_symlink() or not file.is_file() or file.name not in assets:
            return False
        if 'sha256:' + digest(file) != assets[file.name]:
            return False
    return checksum.read_bytes() == (assets[archive.name][7:] + '  ' + archive.name + '\n').encode()


def generated_stage(path):
    # Leave user files, modified stages and incomplete builds alone.
    manifest = path / 'SHA256SUMS'
    if manifest.is_symlink() or not manifest.is_file():
        return False
    entries = list(path.rglob('*'))
    if any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in entries):
        return False
    files = sorted(p for p in entries if p.is_file() and p != manifest)
    if path / 'release.json' not in files or path / 'koda-bom' not in files:
        return False
    return manifest.read_bytes() == ''.join(
        f'{digest(p)}  {p.relative_to(path).as_posix()}\n' for p in files
    ).encode()


def retain(dist, expected=None):
    if dist.is_symlink() or not dist.is_dir():
        return
    releases = dist / 'releases'
    if releases.is_symlink():
        return
    folders = [dist]
    if releases.is_dir():
        folders.extend(p for p in releases.iterdir() if re.fullmatch('v' + VERSION, p.name)
                       and not p.is_symlink() and p.is_dir())
    candidates = {}
    for folder in folders:
        for p in folder.iterdir():
            match = PACKAGE.fullmatch(p.name)
            if not match or p.is_symlink() or (folder != dist and folder.name != 'v' + match[1]):
                continue
            if (match[2] and p.is_file()) or (not match[2] and p.is_dir()):
                candidates[p] = version(match[1])
    # No network call on an already clean system.
    if len(set(candidates.values())) < 2:
        return
    release = latest_release()
    tag = release['tag_name']
    if expected and tag != expected:
        raise SystemExit('Published tag is not GitHub Latest. Older versions were retained.')
    if release['draft'] or release['prerelease'] or not re.fullmatch('v' + VERSION, tag):
        return
    assets = {a['name']: a.get('digest') for a in release['assets'] if a['state'] == 'uploaded'}
    if not any(verified(f, tag, assets) for f in folders if f == dist or f.name == tag):
        raise SystemExit('Local release does not match GitHub Latest. Older versions were retained.')
    for p, number in candidates.items():
        if number >= version(tag[1:]) or p.is_symlink() or p.parent.is_symlink():
            continue
        if p.is_dir() and generated_stage(p):
            shutil.rmtree(p)
        elif p.is_file() and '.tar.gz' in p.name:
            p.unlink()
    for folder in folders[1:]:
        if version(folder.name[1:]) < version(tag[1:]) and not folder.is_symlink() and not any(folder.iterdir()):
            folder.rmdir()


if __name__ == '__main__':
    retain(Path(__file__).resolve().parents[1] / 'dist', *sys.argv[1:])

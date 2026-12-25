#!/usr/bin/env python3
"""Validate the package archive's file set and control metadata."""
import hashlib
import io
import pathlib
import re
import sys
import tarfile


def main(path):
    with tarfile.open(path, mode='r:gz') as outer:
        members = {}
        for item in outer.getmembers():
            name = item.name.lstrip('./')
            if item.isfile() and name not in members:
                stream = outer.extractfile(item)
                if stream is not None:
                    members[name] = stream.read()
    if not {'debian-binary', 'control.tar.gz', 'data.tar.gz'} <= set(members):
        raise ValueError('missing required OpenWrt IPK members')
    if members['debian-binary'] != b'2.0\n':
        raise ValueError('unsupported IPK version')
    with tarfile.open(fileobj=io.BytesIO(members['control.tar.gz']), mode='r:gz') as archive:
        control = archive.extractfile('./control') or archive.extractfile('control')
        if control is None:
            raise ValueError('control file missing')
        fields = dict(re.findall(r'^([A-Za-z0-9-]+):\s*(.*?)\s*$', control.read().decode(), re.M))
    if fields.get('Package') != 'link-diagnostics' or fields.get('Architecture') != 'all':
        raise ValueError('unexpected package name or architecture')
    depends = fields.get('Depends', '')
    for dependency in ('python3-light', 'curl', 'ip-full', 'iw-full'):
        if dependency not in depends:
            raise ValueError('missing dependency: ' + dependency)
    with tarfile.open(fileobj=io.BytesIO(members['data.tar.gz']), mode='r:gz') as archive:
        files = {m.name.lstrip('./'): m for m in archive.getmembers() if m.isfile()}
        expected = {'usr/bin/link-diagnostics', 'usr/share/licenses/link-diagnostics/LICENSE'}
        if set(files) != expected:
            raise ValueError('unexpected data files: ' + repr(sorted(files)))
        script = archive.extractfile(files['usr/bin/link-diagnostics']).read()
        if b'#!/usr/bin/python3' not in script[:80]:
            raise ValueError('unexpected executable')
        for key in expected:
            if files[key].mode & 0o022:
                raise ValueError('group/world-writable package file')
    print('IPK verified:', pathlib.Path(path).name, 'sha256=' + hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest())


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: verify-ipk.py PACKAGE.ipk')
    try:
        main(sys.argv[1])
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise SystemExit('verification failed: ' + str(exc))

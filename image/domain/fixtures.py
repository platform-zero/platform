"""Deterministic, external FULLSSO13 data for a reviewed operator package.

Only policy and render templates, never units, OCI archives or the operator projection.
The operator root carries the digest and empty bind targets, not the archive.
"""
import hashlib
import io
from pathlib import Path
import re
import tarfile

from owner_release import bytes_at, NAMES, require

LIMIT = 32 << 20


def pack(bundle):
    policy = bytes_at(bundle/'site-policy.list').splitlines()
    require(b'full-stack-sso-roster' in policy and b'operator-only-sso-v1' not in policy,
            'expected full SSO policy')
    paths = [bundle/'site-policy.list']
    targets = []
    for directory in sorted(bundle.glob('site-*templates')):
        if directory.name == 'site-operator-sso-templates':
            continue
        require(re.fullmatch(r'site-(?:[a-z0-9]+-)*templates', directory.name)
                and directory.is_dir() and not directory.is_symlink(), 'invalid fixture directory')
        members = sorted(directory.iterdir())
        require(members and all(NAMES.fullmatch(p.name) for p in members), 'invalid fixture member')
        targets.append(directory.name)
        paths.extend(members)
    require({'site-templates', 'site-full-sso-templates'} <= set(targets), 'missing full SSO templates')
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for path in paths:
            raw = bytes_at(path)
            info = tarfile.TarInfo(path.relative_to(bundle).as_posix())
            info.mode = 0o444
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
            require(data.tell() <= LIMIT, 'oversized fixture set')
    require(data.tell() <= LIMIT, 'oversized fixture archive')
    return data.getvalue(), targets


def stage(bundle, payload):
    data, targets = pack(bundle)
    for target in targets:
        (payload/target).mkdir(mode=0o755)
    (payload/'site-policy.list').write_bytes(b'operator-only-sso-v1\n')
    (payload/'qualification.sha256').write_text(hashlib.sha256(data).hexdigest()+'\n')


if __name__ == '__main__':
    import sys
    from owner_release import check_bundle
    bundle, output = map(Path, sys.argv[1:])
    check_bundle(bundle)
    data, _ = pack(bundle)
    with output.open('xb') as stream:
        stream.write(data)

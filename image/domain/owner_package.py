"""Bind the compiler export to its unpublished SSO bundle, never to a site."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import sys

from owner_release import bytes_at, check_bundle, require
from policy import verify

MEMBERS = ('site-operator-sso-templates', 'site-operator-sso.json', 'site-operator-policy.list')
SHARED = ('site-render.tsv', 'inputs.tsv', 'site-full-sso-templates/identity-realm.json')


def present(bundle):
    names = {p.name for p in bundle.iterdir() if p.name.startswith('site-operator-')}
    require(not names or names == set(MEMBERS), 'partial or unexpected operator package')
    return bool(names)


def attach(bundle, export):
    # The caller owns both fresh directories and discards the whole staging
    # area on any failure. Never replace a file or import a second lab graph.
    require(not bundle.is_symlink() and not export.is_symlink() and not present(bundle),
            'expected new SSO package')
    require(verify(bundle) == 'sso' and b'full-stack-sso-roster' in bytes_at(bundle/'site-policy.list').splitlines(),
            'expected full SSO graph')
    check_bundle(export)
    require({p.name for p in export.iterdir()} == {*MEMBERS, 'site-render.tsv', 'inputs.tsv', 'site-full-sso-templates'}
            and {p.name for p in (export/'site-full-sso-templates').iterdir()} == {'identity-realm.json'},
            'unexpected compiler export member')
    require(not (bundle/'site-full-sso-templates').is_symlink() and
            all(bytes_at(bundle/name) == bytes_at(export/name) for name in SHARED), 'different SSO graph')
    shutil.copytree(export/MEMBERS[0], bundle/MEMBERS[0])
    for name in MEMBERS[1:]:
        with (bundle/name).open('xb') as output:
            output.write(bytes_at(export/name))
    check_bundle(bundle)


def digest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'linked or special package member')
        value = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = path.lstat()
        require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns,
                'package changed during review')
        return value


def bundle_digest(bundle):
    return release_pins(bundle, None)[0]


def release_pins(bundle, image):
    # Same framing as LC_ALL=C sorted sha256sum over ./ paths. Reject links,
    # special files and names that need escaping. Include *actual* OCI bytes,
    # both rosters, units and initializers, not just their declared digests.
    # A large OCI or image can take minutes to hash. Retain the identities
    # of early members and their directories through the last digest.
    watched = {}
    directories = {}
    files = []
    def collect(path):
        meta = watched[path] = path.lstat()
        if stat.S_ISDIR(meta.st_mode):
            children = directories[path] = set(path.iterdir())
            for child in children:
                require(re.fullmatch(r'[a-zA-Z0-9_.-]+', child.name), 'invalid package name')
                collect(child)
        else:
            require(path != bundle and stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1,
                    'invalid package member')
            files.append(path.relative_to(bundle).as_posix())
    if image is not None:
        watched[image] = image.lstat()
    collect(bundle)
    result = hashlib.sha256()
    for name in sorted(files):
        result.update(f'{digest(bundle/name)}  ./{name}\n'.encode('ascii'))
    image_pin = digest(image) if image is not None else None
    for path, before in watched.items():
        after = path.lstat()
        require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns and
                before.st_size == after.st_size and before.st_nlink == after.st_nlink and
                before.st_mode == after.st_mode and before.st_mtime_ns == after.st_mtime_ns and
                (path not in directories or set(path.iterdir()) == directories[path]),
                'package changed during review')
    return result.hexdigest(), image_pin


if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) != 3:
        raise SystemExit('usage: owner_package.py UNPUBLISHED_DOMAIN_BUNDLE COMPILER_EXPORT')
    attach(*map(Path, sys.argv[1:]))

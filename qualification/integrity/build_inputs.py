#!/usr/bin/python3 -IB
"""Inventory the exact private, offline paired build inputs (including links and modes).

This is a local content lock, not a signer or an upstream source attestation.
Never inventory a run directory: the only permitted top-level names are the
source export, two clean base tars and lane OCIs, vendor libraries and tools.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generation as g


NAMES = {'src','inputs','oci','tools','m2'}
PACKAGES = ('bash','coreutils','tar','fakeroot','dpkg','passwd','openjdk-21-jdk-headless',
            'openjdk-21-jre-headless','golang-1.24-go','python3.13','squashfs-tools','e2fsprogs',
            'grub-efi-amd64-bin','grub-common','dosfstools','mtools','fdisk','qemu-utils','zstd')


def require(value, message):
    if not value: raise ValueError(message)


def file_record(path, meta):
    # Do not follow a replacement link or wait on a FIFO if the staged
    # input changes between the walk and the open. Cache no source hashes.
    def unchanged(current):
        return os.path.samestat(meta,current) and meta.st_ctime_ns==current.st_ctime_ns
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        require(unchanged(os.fstat(f.fileno())), 'build input replaced')
        digest=hashlib.file_digest(f,'sha256').hexdigest()
        require(unchanged(os.fstat(f.fileno())) and unchanged(path.lstat()), 'build input changed during read')
    return ['file',meta.st_size,digest]


def tree(root):
    root = root.resolve(strict=True)
    rows = []
    for path in sorted(root.rglob('*')):
        name = path.relative_to(root)
        meta = path.lstat()
        mode = stat.S_IMODE(meta.st_mode)
        require(not {'.gradle','.git','.kotlin','node_modules','__pycache__'}.intersection(name.parts),
                'exclude source caches before sealing')
        if stat.S_ISLNK(meta.st_mode):
            target = path.readlink()
            require(not target.is_absolute() and path.resolve(strict=True).is_relative_to(root), 'external symlink')
            row = ['link', str(target)]
        elif stat.S_ISDIR(meta.st_mode):
            row = ['dir']
        else:
            require(stat.S_ISREG(meta.st_mode), 'unexpected special file')
            row = file_record(path,meta)
        rows.append([str(name),mode,*row])
    require(rows, 'empty input tree')
    return rows


def inventory(root, epoch):
    require(re.fullmatch('[1-9][0-9]{9}',epoch), 'fixed build epoch required')
    require({p.name for p in root.iterdir()}==NAMES and
            all(not p.is_symlink() and p.is_dir() for p in root.iterdir()), 'not a fresh input set')
    require({p.name for p in (root/'inputs').iterdir()}=={'svc-base.tar','base.tar','base.oci','dev.oci'},
            'incorrect root or lane set')
    require(all(p.is_file() and p.suffix=='.oci' for p in (root/'oci').iterdir()), 'unexpected archive input')
    for name in ('tools/gradle-8.14.3/bin/gradle','tools/skopeo','src/workplace/tests/stack-workplace.json'):
        require((root/name).is_file(), 'missing tool or profile')
    versions = subprocess.check_output(['dpkg-query','-W','-f=${Package}=${Version}:${Architecture}\\n',*PACKAGES],
                                       env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},text=True).splitlines()
    return dict(format='p0-local-build-1',epoch=epoch,tools=sorted(versions),inputs=tree(root))


def check(root, lock, pin):
    require(re.fullmatch('[0-9a-f]{64}',pin),'unreviewed lock')
    manifest = g.pinned_json(lock,pin,16*1024**2)
    require(inventory(root,manifest['epoch'])==manifest,'changed inputs or builder packages')
    return manifest['epoch']


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('inventory','check'))
    parser.add_argument('root',type=Path)
    parser.add_argument('lock',type=Path)
    parser.add_argument('epoch_or_sha256')
    args=parser.parse_args()
    if args.mode=='inventory':
        require(not args.lock.resolve().is_relative_to(args.root.resolve()),'keep lock separate')
        manifest=inventory(args.root,args.epoch_or_sha256)
        data = g.canonical(manifest)
        require(len(data)<=16*1024**2,'oversize build inventory')
        g.durable(args.lock,data)
        with g.cold['opened'](args.lock.parent, os.O_DIRECTORY|os.O_RDONLY) as parent:
            os.fsync(parent)
        print(hashlib.sha256(data).hexdigest())
    else:
        print(check(args.root,args.lock,args.epoch_or_sha256))

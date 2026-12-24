#!/usr/bin/python3 -IB
"""Patch one reviewed, ABI-compatible OCI pin on a stopped Services OS disk.

Never mount P0SITE here. No VM launch, registry access or automatic rollback.
"""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile


SHARE = Path('usr/share/p0')
UNITS = Path('etc/containers/systemd')
FENCE = '.updating-component'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def file_hash(path):
    digest=sha256()
    with path.open('rb') as source:
        while block:=source.read(1<<20):
            digest.update(block)
    return digest.hexdigest()


def direct(path):
    require(path.resolve(strict=True)==path and path.is_file() and path.stat().st_nlink==1,
            'expected a direct, single-link file')
    return path


def changes(root, name, previous, replacement):
    require(re.fullmatch('[a-z][a-z0-9-]{0,39}',name) and previous!=replacement and
            all(re.fullmatch('[a-f0-9]{64}',p) for p in (previous,replacement)), 'invalid component transition')
    share=root/SHARE
    require(not os.path.lexists(share/'domain.json') and not os.path.lexists(share/'domain-edge.json'),
            'operator releases require separate whole-package admission')
    require(not os.path.lexists(share/FENCE) and FENCE.encode() in direct(root/'usr/libexec/p0/prepare-site').read_bytes(),
            'unresolved update or unsupported release')
    index=direct(share/'images.tsv')
    rows=index.read_text().splitlines(keepends=True)
    old=f'{name}.oci\t{previous}\n'
    require(rows.count(old)==1 and sum(previous in line for line in rows)==1 and
            not any(replacement in line for line in rows),'stale, shared or duplicate image')
    archive=direct(share/'images'/(name+'.oci'))
    unit=direct(root/UNITS/('p0v3-vm-'+name+'.container'))
    entries=unit.read_text().splitlines(keepends=True)
    require(entries.count('Image='+previous+'\n')==1 and entries.count('Pull=never\n')==1 and
            sum(line.startswith('Image=') for line in entries)==1,'unexpected Quadlet image policy')
    for path in (root/UNITS).iterdir():
        if path.suffix=='.container':
            require(direct(path).read_text().count(previous)==int(path==unit),'shared image reference')
    return archive, {unit:''.join(entries).replace(previous,replacement).encode(),
                     index:''.join(rows).replace(previous,replacement).encode()}


def sync(path):
    fd=os.open(path,os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def apply(root, name, previous, replacement, source, pin):
    archive,metadata=changes(root,name,previous,replacement)
    share=root/SHARE
    with tempfile.TemporaryDirectory(dir=share) as tmp:
        staged=Path(tmp)/archive.name
        shutil.copyfile(direct(source),staged)
        require(file_hash(staged)==pin,'wrong archive digest')
        config=sp.check_output(['skopeo','inspect','--raw','--config','oci-archive:'+str(staged)],
                               stdin=sp.DEVNULL,timeout=180)
        require(sha256(config).hexdigest()==replacement,'wrong OCI config')
        for path,data in metadata.items():
            (Path(tmp)/path.name).write_bytes(data)
        # Flush every staged byte before committing an interruption fence. If
        # interrupted after that point, refuse boot until an offline review.
        for dest in (archive,*metadata):
            path=Path(tmp)/dest.name
            path.chmod(0o644)
            with path.open('rb') as stream:
                os.fsync(stream.fileno())
        sync(tmp)
        with (share/FENCE).open('x') as record:
            record.write(f'{name} {previous} {replacement} {pin}\n')
            record.flush()
            os.fsync(record.fileno())
        sync(share)
        for dest in (archive,*metadata):
            (Path(tmp)/dest.name).replace(dest)
            sync(dest.parent)
        require(file_hash(archive)==pin and all(p.read_bytes()==data for p,data in metadata.items()),'readback failed')
        (share/FENCE).unlink()
        sync(share)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('name')
    parser.add_argument('source',type=Path)
    for field in ('previous','replacement','pin'):
        parser.add_argument('--'+field,required=True)
    args=parser.parse_args()
    require(os.geteuid()==0 and args.root.is_absolute() and args.root.resolve(strict=True)==args.root
            and not args.root.samefile('/') and args.root.stat().st_dev!=Path('/').stat().st_dev,'offline root required')
    mounts=sp.check_output(['findmnt','-rnR','-M',args.root,'-o','LABEL,FSTYPE,FSROOT,OPTIONS'],text=True).splitlines()
    require(len(mounts)==1 and mounts[0].startswith('P0ROOT ext4 / ') and
            {'rw','nodev','nosuid','noexec'}<=set(mounts[0].split()[-1].split(',')),'expected only the offline P0ROOT mount')
    apply(**vars(args))
    print(args.name,args.previous,args.replacement,args.pin)

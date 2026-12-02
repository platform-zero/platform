#!/usr/bin/env python3
"""Review just the public, uncommissioned SOGO1 image. No boot, site or admission.

Read the pinned nine-fragment image directly, not its sidecar bundle. The
reported hashes are of public unrendered inputs; never pass a site disk here.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

IMAGE = 'e0a3b9a7ea5b7afd1a6fd8fd062b92209c1c4ef095ac5051a07fa08a82be616a'
GIB = 1 << 30
PINS = {
    'services.list': '6a01dc49b362d29cdd5d3d93e3c0d4c4e742b10ea169474aaa6aed7e8e6402e3',
    'initializers.tsv': '3908b7a889d7f9081c78f7bc7c942d736c8a62a6503ab7970ed926b96ddcc9aa',
    'images.tsv': '02d02db7dd0e13d0e99a70c02e6405005f420e80a7500748964933e76e063077',
    'site-policy.list': '75e9b11987d8f5ed97204478aab91243c1de8b2afe0c8c292cec0f50b9b8674d',
    'site-sogo-templates/mail-seed.json': '901523bd129cd74064af0ad21a563ec602882008746a7d61679df5bac070a7d0',
    'site-sogo-templates/mail-users.json': '996da9dd7834e112e059a81c2fc75cb588dfc8634b10a536153950a92113ba84',
    'site-sogo-templates/sogo.conf': 'd43c7ec64d4d5e0c6419659119c13d82a59d27397f2ab1ad8fdf300319304b56',
    'site-sogo-templates/sogo-setup.sql': 'bbcc081b86480a0a5cbc98fbe6def759ff36a659d012d92b41f6909d2762936d',
}


def need(ok):
    if not ok:
        raise ValueError('SOGO1 image review refused')


def run(argv, *, capture=False):
    return subprocess.run(argv, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},
                          timeout=180, check=True).stdout


def sha_file(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def review(image, scratch):
    need(os.getuid() != 0 and image.is_absolute() and image.resolve(strict=True) == image and
         scratch.is_absolute() and scratch.resolve(strict=True) == scratch)
    root = scratch.stat()
    need(stat.S_ISDIR(root.st_mode) and root.st_uid == os.getuid() and stat.S_IMODE(root.st_mode) == 0o700)
    def identity():
        st = image.lstat()
        need(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o222)
        return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    before = identity(); need(sha_file(image) == IMAGE)
    # Hash before invoking image tools: a file with a different pin is not this review subject.
    info = json.loads(run(['qemu-img','info','-f','qcow2','--output=json',image], capture=True))
    size = info['virtual-size']
    need(info['format'] == 'qcow2' and 'backing-filename' not in info and
         'data-file' not in info['format-specific']['data'] and 0 < size <= 5*GIB and
         shutil.disk_usage(scratch).free >= 2*size + (128<<20))
    with tempfile.TemporaryDirectory(dir=scratch, prefix='.sogo-public-root-') as tmp:
        raw = Path(tmp)/'release.raw'; squash = Path(tmp)/'release.squashfs'
        run(['qemu-img','convert','-m','1','-f','qcow2','-O','raw',image,raw])
        table = json.loads(run(['/usr/sbin/sfdisk','--json',raw], capture=True))['partitiontable']
        part, = table['partitions']
        need(table['label'] == 'gpt' and table['sectorsize'] == 512 and part['start'] == 2048 and
             part['type'] == 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B')
        run(['mcopy','-i',f'{raw}@@1048576','::/live/filesystem.squashfs',squash])
        for name, pin in PINS.items():
            data = run(['unsquashfs','-processors','1','-cat',squash,'usr/share/p0/'+name], capture=True)
            need(0 < len(data) < 65536 and hashlib.sha256(data).hexdigest() == pin)
            if name == 'site-policy.list': need(data == b'owner-email\nowner-login\n')
    need(identity() == before and sha_file(image) == IMAGE and identity() == before)
    return {'kind':'public-image-review-only','imageSha256':IMAGE,'liveRootFilePins':PINS}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image',type=Path); parser.add_argument('private_scratch_parent',type=Path)
    args = parser.parse_args(); os.umask(0o077)
    try:
        result = review(args.image,args.private_scratch_parent)
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        sys.exit('SOGO1 public image review refused; no appliance or admission result.')
    print(json.dumps(result,sort_keys=True,indent=2))

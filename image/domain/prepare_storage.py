#!/usr/bin/python3
"""Install a private OS copy, uncommissioned P0SITE disk and OVMF vars. No boot."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys

import install
from release_receipt import check, require, sha256, unique_keys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from site_recovery_test_support import (COLD_TOOL, TransportError, provision_recovery, recovery_store,
                                        site_disk_uuid, sync_directory)

GIB = 1024**3
DISK_BYTES = 160 * GIB
MIN_FREE = 178 * GIB
VARS = Path('/usr/share/OVMF/OVMF_VARS_4M.fd')


def verify_receipt(receipt, pin):
    with receipt.open('rb') as handle:
        data = handle.read(131073)
    require(len(data) <= 131072, 'qualification receipt too large')
    check(json.loads(data, object_pairs_hook=unique_keys), pin)


def create_file(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb')


def publish_receipt(target, manifest):
    # The incomplete directory is an exclusive claim, not a storage receipt.
    # Flush all earlier names before exposing even a single byte of the receipt.
    sync_directory(target)
    sync_directory(target.parent)
    cold = runpy.run_path(str(COLD_TOOL))
    try:
        with cold['new_output'](target/'storage.json') as fd:
            data = (json.dumps(manifest, sort_keys=True)+'\n').encode('ascii')
            if os.write(fd, data) != len(data): raise OSError('short storage receipt')
    except cold['Refused']:
        raise ValueError('storage receipt already exists; do not reuse this target') from None


def prepare(image, receipt, pin, target, custody):
    require(os.geteuid() != 0, 'storage must be prepared by its non-root operator')
    require(image.absolute() == image.resolve(strict=True), 'expected a direct image path')
    image = image.absolute()
    parent = target.parent.resolve(strict=True)
    target = parent / target.name
    require(target.name not in ('', '.', '..') and not any(c in str(image)+str(target) for c in ',\n\r'),
            'ambiguous deployment path')
    meta = parent.stat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid() and not meta.st_mode & 0o077,
            'require a pre-existing private parent owned by the operator')
    image_meta = image.lstat()
    require(stat.S_ISREG(image_meta.st_mode) and not image_meta.st_mode & 0o222 and
            image_meta.st_uid == os.geteuid() and image_meta.st_nlink == 1,
            'release image must be an owned single-link read-only regular file')

    def check_image():
        current = image.lstat()
        require(os.path.samestat(image_meta, current) and image_meta.st_ctime_ns == current.st_ctime_ns,
                'release image changed during preparation')
    require(VARS.is_file() and not os.path.lexists(target), 'missing OVMF vars template or target already exists')
    store = recovery_store(custody, target)
    verify_receipt(receipt, pin)
    # A lab-only root can pass all disposable sites. The lock, not a
    # self-declared receipt field, binds this exact image to operator support.
    packages = [package for package, root in install.OPERATOR_RELEASE_LOCK if root == pin]
    require(len(packages) == 1, 'no unique admitted operator package for this image')
    require(sha256(image) == pin, 'image bytes differ from the reviewed pin')
    check_image()
    # Reserve rather than overcommit a production disk.
    space = os.statvfs(parent)
    require(space.f_bavail * space.f_frsize >= MIN_FREE, 'insufficient storage headroom')
    info = json.loads(subprocess.check_output(['qemu-img','info','-f','qcow2','--output=json',image],
                                              stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30))
    require('backing-filename' not in info and 'data-file' not in info['format-specific']['data']
            and not info.get('snapshots'), 'standalone release template required')
    require(space.f_bavail * space.f_frsize >= MIN_FREE + max(info['virtual-size'],image_meta.st_size),
            'insufficient OS and site storage headroom')
    target.mkdir(mode=0o700)  # Exclusive claim. Never adopt a partial directory.
    try:
        system = target/'system.qcow2'
        with create_file(system) as out, image.open('rb') as template:
            shutil.copyfileobj(template,out,1 << 20)
            out.flush()
            os.fsync(out.fileno())
        check_image()
        require(sha256(system)==pin and not system.samefile(image), 'invalid installed OS copy')
        disk = target/'site.raw'
        with create_file(disk) as handle:
            os.posix_fallocate(handle.fileno(), 0, DISK_BYTES)
            handle.flush()
            os.fsync(handle.fileno())
        subprocess.run(['/usr/sbin/mke2fs', '-q', '-F', '-m', '0', '-L', 'P0SITE', '-t', 'ext4',
                        '-E', 'nodiscard', disk], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=180)
        with disk.open('rb') as handle:
            os.fsync(handle.fileno())
        with create_file(target/'ovmf-vars.fd') as out, VARS.open('rb') as template:
            shutil.copyfileobj(template, out)
            out.flush()
            os.fsync(out.fileno())
        disk_uuid = site_disk_uuid(disk)
        provision_recovery(store, target, disk_uuid)
        # Written last; this is a storage receipt, never permission to boot or expose a site.
        manifest = dict(schema=2, state='uncommissioned', image=str(image), sha256=pin,
                        systemDisk=system.name, systemVirtualBytes=info['virtual-size'],
                        operatorPackageSha256=packages[0],
                        disk='site.raw', diskBytes=DISK_BYTES, diskUuid=disk_uuid,
                        firmwareVars='ovmf-vars.fd', recoveryBinding='recovery-binding.json')
        check_image()
        publish_receipt(target, manifest)
    except (OSError, subprocess.SubprocessError, TransportError):
        raise ValueError('storage preparation incomplete; do not boot or reuse this target') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('receipt', type=Path)
    parser.add_argument('new_site_directory', type=Path)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--recovery-store', type=Path, required=True, help='existing independent owner-only age identity store')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        prepare(args.image, args.receipt, args.sha256, args.new_site_directory, args.recovery_store)
    except (OSError, TransportError, ValueError):
        parser.exit(1, 'Storage preparation refused or incomplete; no boot or publication attempted.\n')
    print('Uncommissioned storage and firmware variables prepared. No VM started.')


if __name__ == '__main__':
    main()

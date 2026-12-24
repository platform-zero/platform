#!/usr/bin/python3 -IB
"""Offline Debian package upgrade on an isolated installation; no existing site disk."""
import argparse
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ovmf_test import boot, digest, need


def payload(work):
    # No maintainer scripts, downloads or private inputs. A real executable
    # and package database entry must change, not just a reboot marker.
    tree = work/'package'
    metadata = tree/'DEBIAN'
    metadata.mkdir(parents=True, mode=0o755)
    metadata.chmod(0o755)
    exe = tree/'usr/bin/p0-update-probe'
    exe.parent.mkdir(parents=True)
    for directory in (tree/'usr', exe.parent):
        directory.chmod(0o755)
    for version in ('1','2'):
        (metadata/'control').write_text('Package: p0-update-probe\nArchitecture: all\nVersion: '+version+
            '\nMaintainer: P0 <test@p0.invalid>\nDescription: Disposable update check\n')
        exe.write_text('#!/bin/sh\necho '+version+'\n')
        exe.chmod(0o755)
        sp.run(['dpkg-deb','--root-owner-group','--build',tree,work/(version+'.deb')],check=True)
    disk = work/'updates.tar'
    sp.run(['tar','-C',work,'-cf',disk,'1.deb','2.deb'],check=True)
    return disk


def project(line):
    line = line.removesuffix('\r')
    if re.fullmatch(r'P0-UPDATE (install|restart|replace) (passed|failed [1-9][0-9]{0,3})',line):
        return line
    return None


def run(role, image, pin, scratch):
    image = image.resolve(strict=True)
    need(digest(image)==pin, 'unreviewed OS template')
    with tempfile.TemporaryDirectory(dir=scratch,prefix='update-') as folder:
        work = Path(folder).resolve()
        site = work/'data.raw'
        with site.open('xb') as stream:
            stream.truncate(2<<30)
        services = role=='services'
        features = [] if services else ['-O','project']
        sp.run(['/usr/sbin/mke2fs','-q','-t','ext4',*features,'-L','P0SITE' if services else 'P0WORK',
                '-E','root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0',site],check=True)
        if not services:
            sp.run(['/usr/sbin/tune2fs','-Q','prjquota',site],check=True)
        updates = payload(work)
        for phase in ('install','restart','replace'):
            marker = 'P0-UPDATE '+phase+' '
            result = boot(work,image,site,phase,marker,role,observer=HERE/'tests/writable-observer.sh',
                          observer_args=(phase,digest(updates)),observer_uart=True,independent=True,
                          hold_prepare=services,check_payload=updates,serial_project=project,
                          os_phase=phase if phase!='replace' else None, observer_seconds=120,boot_seconds=180,
                          memory_mib=8192,cpus=4,shutdown_seconds=90)
            need(result==marker+'passed','upgrade check failed')
            need(digest(image)==pin,'template changed')
            sp.run(['/usr/sbin/e2fsck','-fn',site],check=True,stdout=sp.DEVNULL)
        sp.run(['qemu-img','check','-q','-f','qcow2',work/'os-disk/system.qcow2'],check=True)
        print('P0-UPDATE',role,'verified')


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role',choices=['services','workplace'])
    parser.add_argument('image',type=Path)
    parser.add_argument('pin')
    parser.add_argument('scratch',type=Path)
    run(**vars(parser.parse_args()))

"""Disposable private Caddy 2.11.7 -> 2.11.9 compatibility rehearsal only."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

from ovmf_test import attach_offline_os, boot, digest, need

HERE=Path(__file__).resolve().parent


def offline_patch(work,image,archive):
    tool=shutil.which('skopeo')
    need(tool and archive.is_file() and 0<archive.stat().st_size<64<<20,'need skopeo and reviewed local Caddy archive')
    release=work/'caddy.oci'
    shutil.copyfile(archive,release)
    raw=subprocess.check_output([tool,'inspect','--raw','oci-archive:'+str(release)],timeout=60)
    need(hashlib.sha256(raw).hexdigest()=='fc9cbc100585871d18d4e451cca7021785c90a7006087427ae5ceb3e4efe6424',
         'wrong private Caddy replacement')
    payload=work/'component.tar'
    with tarfile.open(payload,'x') as tar:
        tar.add(Path(tool).resolve(strict=True),arcname='skopeo',recursive=False)
        for path in (HERE/'update-component.py',release):
            tar.add(path,arcname=path.name,recursive=False)
    blank=work/'blank.raw'
    with blank.open('xb') as stream: stream.truncate(1<<30)
    subprocess.run(['mke2fs','-q','-t','ext4','-L','P0SITE','-E','root_owner=0:0,root_perms=0700',blank],check=True)
    def project_patch(line):
        line=line.removesuffix('\r')
        if line=='P0-PATCH attach':
            attach_offline_os(work/'patch.sock')
        elif re.fullmatch('P0-PATCH (passed|failed [1-9][0-9]{0,2})',line):
            return line
        return None
    result=boot(work,image,blank,'patch','P0-PATCH ','services',observer=HERE/'tests/component-observer.sh',
                observer_args=(digest(payload),digest(release)),maintenance=True,observer_uart=True,
                serial_project=project_patch,independent=True,check_payload=payload,hold_prepare=True,
                memory_mib=8192,cpus=4,observer_seconds=300,boot_seconds=360,shutdown_seconds=90)
    need(result=='P0-PATCH passed','offline component rehearsal: '+result)
    subprocess.run(['qemu-img','check','-q','-f','qcow2',work/'os-disk/system.qcow2'],check=True)

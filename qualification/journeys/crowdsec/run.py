#!/usr/bin/env python3
"""Exercise the shipped CrowdSec decision CLI on a fresh no-NIC Debian VM."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
IMAGE = HERE.parents[2] / 'image'
sys.path.insert(0, str(IMAGE))
from ovmf_test import FIRMWARE, diagnostics, boot_observer


def run(image, scratch):
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp, tempfile.TemporaryDirectory(dir='/dev/shm') as private:
        w, p = Path(tmp), Path(private)
        disk = w/'site.raw'
        with disk.open('xb') as f: f.truncate(48 << 30)
        sp.run(['mke2fs','-q','-F','-m','0','-L','P0SITE','-t','ext4',disk],check=True)
        (p/'notice').write_text('Disposable operator test site.\n')
        sp.run([IMAGE/'build-profile.sh','policy','--owner-login','labowner','--owner-email','labowner@p0.invalid','--planka-notice',p/'notice','--smbios',p/'policy'],check=True)
        qmp = p/'qmp'; fw = w/'vars.fd'; shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd',fw)
        args=['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host','-smp','6','-m','12288','-nic','none','-display','none','-monitor','none','-serial','stdio','-qmp',f'unix:{qmp},server=on,wait=off','-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd','-drive',f'if=pflash,format=raw,file={fw}','-drive',f'if=virtio,format=qcow2,readonly=on,file={image}','-drive',f'if=virtio,format=raw,file={disk}','-smbios',(p/'policy').read_text().strip()]
        args+=diagnostics('decisions',HERE/'guest.sh',750,independent=True,observer_uart=True,public_credentials={'p0-crowdsec-journey':(HERE/'guest.py').read_bytes()},import_credentials=('p0-crowdsec-journey',))
        def project(line):
            if re.fullmatch(r'P0-DECISION rejected (startup|initial|create|read|tls|expiry|remove|line [0-9]+)',line):raise RuntimeError(line)
            if re.fullmatch(r'P0-DECISION passed [1-9][0-9]* [1-9][0-9]* (401|403)',line):return line
        print(boot_observer(args,qmp,w/'result',w/'shutdown','P0-DECISION passed ',780,100,project),flush=True)

if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);v=a.parse_args();run(v.image.resolve(strict=True),v.scratch.resolve(strict=True))

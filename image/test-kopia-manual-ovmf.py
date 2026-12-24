#!/usr/bin/env python3
"""One explicitly launched, isolated manual Kopia appliance lifecycle. No browser claim."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import signal
import stat
import sys

from ovmf_test import os_drive, FIRMWARE, boot_observer, call, diagnostics, digest, need

HERE = Path(__file__).resolve().parent
HEX = r'[a-f0-9]{64}'
PHASES = ('install', 'reboot', 'restore')


def save(path, obj):
    data = (json.dumps(obj, sort_keys=True, separators=(',', ':'))+'\n').encode()
    with path.open('xb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    return hashlib.sha256(data).hexdigest()


def boot(run, image, disk, password_disk, phase, prior):
    qmp = run / (phase + '.sock')
    vars = run / (phase + '.vars')
    shutil.copyfile(FIRMWARE / 'OVMF_VARS_4M.fd', vars)
    args = ['qemu-system-x86_64', '-name', 'p0-kopia-'+phase, '-nodefaults', '-machine', 'q35,accel=kvm',
            '-cpu', 'host', '-m', '3072', '-smp', '2', '-display', 'none', '-monitor', 'none', '-nic', 'none',
            '-qmp', f'unix:{qmp},server=on,wait=off', '-serial', 'stdio',
            '-drive', f'if=pflash,format=raw,readonly=on,file={FIRMWARE / "OVMF_CODE_4M.fd"}',
            '-drive', f'if=pflash,format=raw,file={vars}',
            '-drive', os_drive(run, image, {'install':'install','reboot':'restart'}.get(phase)),
            '-drive', f'if=virtio,format=raw,file={disk}',
            '-drive', f'if=none,id=operator-key,format=raw,readonly=on,file={password_disk}',
            '-device', 'virtio-blk-pci,drive=operator-key,serial=p0-kopia-custody']
    args += diagnostics(phase, HERE/'tests/kopia-manual-lifecycle.sh', 450,
                        observe_mount=True, observer_args=(prior,), observer_uart=True)
    marker = f'P0-KOPIA done {phase} '
    stop = rf'P0-KOPIA stop {phase} (admission|manual-boundary|init|snapshot|original-intents|list|verify|remove-export|restore|cleanup)'
    def project(line):
        if re.fullmatch(stop, line):
            raise RuntimeError(line)
        return line if re.fullmatch(re.escape(marker)+HEX, line) else None
    end = boot_observer(args, qmp, run/(phase+'.witness'), run/(phase+'.shutdown'), marker, 480, 120, project)
    pin = end.removeprefix(marker)
    need(re.fullmatch(HEX, pin), 'missing manual task witness')
    return pin


def execute(image, pin, run, recovery_store):
    image = image.absolute(); run = run.absolute()
    need(os.getuid()!=0 and re.fullmatch(HEX,pin) and image.resolve(strict=True)==image and
         image.is_file() and not image.stat().st_mode & 0o222 and run.parent.resolve(strict=True)==run.parent and
         run.parent.stat().st_uid==os.getuid() and stat.S_IMODE(run.parent.stat().st_mode)==0o700 and not os.path.lexists(run) and
         all(c not in str(p) for p in (run,image) for c in ',\n\r') and len(os.fsencode(run/'restore.sock'))<108,
         'invalid isolated appliance input')
    tr = runpy.run_path(str(HERE/'site_recovery_test_support.py'))
    cold = runpy.run_path(str(HERE/'cold-site.py'))
    store = tr['recovery_store'](recovery_store,run)
    tr['standalone_image'](image)
    need(digest(image)==pin and shutil.disk_usage(run.parent).free>14*1024**3, 'image digest or recovery capacity')
    run.mkdir(mode=0o700)
    case = save(run/'case.intent', {'case':'kopia-manual','imageSha256':pin,'applianceBrowser':False,
              'observerSha256':digest(HERE/'tests/kopia-manual-lifecycle.sh'),'recoveryKeyProvisioning':'first-start-v1'})
    password_disk = run/'operator-key.raw'
    with password_disk.open('xb') as key:
        key.write((secrets.token_hex(32)+'\n').encode().ljust(512,b'\0')); key.flush(); os.fsync(key.fileno())
    password_disk.chmod(0o400)
    key_pin = digest(password_disk)
    source = run/'site.raw'
    with source.open('xb') as f: f.truncate(4*1024**3)
    call(['/usr/sbin/mke2fs','-q','-F','-t','ext4','-L','P0SITE','-E','root_owner=0:0,root_perms=0700',source])
    previous = case; original = 'new'; phase='install'
    try:
        recovery = tr['provision_recovery'](store,run,tr['site_disk_uuid'](source))
        binding_pin = digest(run/'recovery-binding.json')
        for phase in PHASES:
            need(digest(run/'recovery-binding.json')==binding_pin,'original recovery binding changed')
            intent = save(run/(phase+'.intent'), {'caseIntentSha256':case,'phase':phase,'previousReceiptSha256':previous,
                                                   'recoveryBindingSha256':binding_pin})
            if phase != 'restore':
                disk=source
                seen=boot(run,image,disk,password_disk,phase,original)
            else:
                disk, source_id, source_pin = tr['cold_copy'](run,source,900,recovery=(store,recovery))
                with cold['opened'](source,os.O_RDWR | os.O_NONBLOCK) as fd:
                    cold['check_file'](fd)
                    with cold['cold_lease'](fd):
                        cold['check_site'](fd)
                        seen=boot(run,image,disk,password_disk,phase,original)
                        need(fcntl.fcntl(fd,fcntl.F_GETLEASE)==fcntl.F_WRLCK,'stopped source lease broken')
                need(tr['file_identity'](source)==source_id and digest(source)==source_pin and not source.samefile(disk),
                     'original source changed or not independent')
            tr['fsck'](disk)
            need(digest(image)==pin and digest(password_disk)==key_pin,'image or original out-of-band custody changed')
            if phase=='install': original=seen
            need(seen==original,'original native repository or snapshot changed')
            previous=save(run/(phase+'.receipt'),{'phase':phase,'phaseIntentSha256':intent,'previousReceiptSha256':previous,
                          'imageSha256':pin,'originalSnapshotAndRepositorySha256':original,'noCommissioningPolicy':True,
                          'cleanShutdown':True,'offlineFsck':True,**({'stoppedSourceSha256':source_pin,
                          'independentEncryptedRestore':True,'originalBytesRecovered':True} if phase=='restore' else {})})
            print(phase+' receipt '+previous,flush=True)
    except (Exception, KeyboardInterrupt):
        save(run/'stopped.json',{'phase':phase,'caseIntentSha256':case,'noReplay':True})
        raise
    print('Kopia manual lifecycle completed; independent receipt review required.',flush=True)


if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('image',type=Path);a.add_argument('sha256');a.add_argument('new_run',type=Path)
    a.add_argument('--recovery-store',type=Path,required=True,help='separate existing owner-only recovery store')
    args=a.parse_args()
    try: execute(args.image,args.sha256,args.new_run,args.recovery_store)
    except (Exception,KeyboardInterrupt) as e:
        if re.fullmatch(r'P0-KOPIA stop (install|reboot|restore) [a-z-]+',str(e)): print(str(e),file=sys.stderr)
        print('Kopia manual lifecycle stopped; do not replay.',file=sys.stderr)
        sys.exit(1)

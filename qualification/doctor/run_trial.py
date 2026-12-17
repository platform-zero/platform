"""One private synthetic OWNER1 fault trial. Only through run-trial.sh."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import threading

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path[:0]=[str(p) for p in (HERE,HERE.parent/'full_stack',ROOT/'image',ROOT/'image/domain')]
import shared_vm as vm
from boot_progress import Timeline
from certificates import verified_leaf
from domain_crl import checked_snapshot
from domain_mux import split
from elastic_memory import Controller, full_policy, guest_args, verify_telemetry
from leaf_link import exchange, provision
from site_recovery_test_support import provision_recovery, site_disk_uuid, standalone_image
from verify import verify_edge
import trial
import doctor
import history
from inventory import encode, export, fingerprint, require

# No arbitrary release or live site selection. Reviewed diagnostic image to
# independent inventory pin; private SSO admission is also required by the VM.
REVIEWED = {'580a8c3cda3bd9091123b83fe0cc5ef0678ba876675cc1794ec9f141b0a87ba0':
            '533d5056bee758fac50c2a03efe7341cf3e055203a619a8694dd41be87e38256'}


def inputs(output,inv,*,soak=False):
    notice=output/'notice'
    notice.write_text('Disposable Doctor fault trial only. No production use.\n')
    policy=output/'policy'
    sp.run([ROOT/'image/build-profile.sh','policy','--owner-login','scopeowner','--owner-email','scopeowner@p0.invalid',
            '--planka-notice',notice,'--operator-only-sso','--private-owner-mail','--accept-qbittorrent-notice',policy],check=True)
    record=policy.read_bytes()
    require(record.startswith(b'P0-COMMISSION-OWNER1\nowner-login=scopeowner\n'))
    observer=output/'observer'
    trial.observer(observer,inv)
    args=vm.diagnostics('full-sso',observer,75*3600 if soak else 3600,independent=True,observer_uart=True,
                        public_credentials={'p0-commission-v1':record},import_credentials=('p0-commission-v1',))
    require(sum(len(v.encode())+1 for v in args+guest_args(99) if v.startswith('type=11,'))<=65525)
    return args


def command(image_fd,disk,firmware,qmp,edge,guest,agent,ports,credentials):
    forwards=','.join(f'hostfwd=tcp:127.0.0.1:{p}-10.0.2.15:{g}' for p,g in zip(ports,(443,2993,8443),strict=True))
    return ['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host','-smp','6',
            *full_policy(8).arguments(),'-display','none','-monitor','none','-serial','stdio',
            '-nic','user,model=virtio-net-pci,mac=52:54:00:70:00:01,restrict=on,'+forwards,
            '-device','virtio-serial-pci','-chardev',f'socket,id=leaf,fd={edge.fileno()}',
            '-device','virtserialport,chardev=leaf,name=net.datamancy.leaf',
            '-chardev',f'socket,id=wire,fd={guest.fileno()}','-serial','chardev:wire','-qmp',f'unix:{qmp},server=on,wait=off',
            '-drive',f'if=pflash,format=raw,readonly=on,file={vm.FIRMWARE}/OVMF_CODE_4M.fd',
            '-drive',f'if=pflash,format=raw,file={firmware}',
            '-drive',f'if=none,id=root,format=qcow2,readonly=on,file=/proc/self/fd/{image_fd}',
            '-device','virtio-blk-pci,drive=root,bootindex=1','-drive',f'if=virtio,format=raw,file={disk}',
            *guest_args(agent.fileno()),*credentials]


def boot(args,inv,spec,image_fd,disk,firmware,credentials):
    phases=set()
    output=args.output
    with Timeline(output,1,phases) as timeline, ExitStack() as stack:
        temp=Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp')))
        chain,key,leaf=verified_leaf()
        del key
        checked_snapshot(temp,chain,args.crl)
        del chain
        host,guest=map(stack.enter_context,socket.socketpair())
        control,agent=map(stack.enter_context,socket.socketpair())
        link,edge=map(stack.enter_context,socket.socketpair())
        link.settimeout(120)
        qmp=temp/'qmp'
        ports=[vm.unused_port() for _ in range(3)]
        require(len(set(ports))==3)
        cmd=command(image_fd,disk,firmware,qmp,edge,guest,agent,ports,credentials)
        def abort():
            try:host.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        path=output/'memory.jsonl'
        memory=Controller(8,path,qmp,control,abort,doctor_soak=args.soak_72h)
        vm.admit(output,elastic=True)
        proc=sp.Popen(cmd,pass_fds=(edge.fileno(),image_fd,guest.fileno(),agent.fileno()),
                      stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL)
        guest.close();agent.close();edge.close()
        reader=threading.Thread(target=vm.observe_boot,args=(proc.stdout,phases),daemon=True)
        try:
            reader.start();timeline.event('vm-launched');memory.start()
            session=vm.Session(host,temp,0,0,timeline)
            session.ready();memory.check()
            timeline.event('database-bindings-verified',profile='owner-empty')
            exchange(link,b'DOMAIN1')
            chain,key,current=verified_leaf()
            require(leaf==current)
            provision(link,chain,key)
            del chain,key
            web,mail,public=ports
            verify_edge(public,ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt'),leaf)
            with split(public,web) as (port,snapshot,_):
                client=temp/'client';client.mkdir(mode=0o700)
                result=trial.exercise(session,client,port,mail,output,inv,args.sha256,spec,
                                      soak_disk=disk if args.soak_72h else None)
                require({'auth.datamancy.net','grafana.datamancy.net'}<=set(snapshot()))
        finally:
            try:memory.stop()
            finally:
                timeline.event('shutdown-requested')
                failure=vm.stop_vm(proc,qmp,timeout=360)
            reader.join(timeout=5)
            require(not failure and not reader.is_alive())
            proc.stdout.close()
            audit=vm.stopped_site(disk,timeline,audit=True)
            timeline.event('shutdown-clean',console_phases=sorted(phases))
        memory.check_finished()
        verify_telemetry(path.read_bytes(),full_policy(8),cut=False,doctor_soak=args.soak_72h)
        require(audit['signatures'].get('jellyfin-library')==1)
        return dict(result, clean=True, telemetry=True, audit=audit, releaseCredit=False,
                    observerSha256=hashlib.sha256((output/'observer').read_bytes()).hexdigest())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('image','bundle','crl','output','custody'):
        parser.add_argument(name,type=Path)
    parser.add_argument('--sha256',required=True,choices=REVIEWED)
    parser.add_argument('--soak-72h',action='store_true',help='additional real-time Services observation only')
    args=parser.parse_args()
    require(sys.flags.isolated and not sys.flags.optimize and os.getuid()!=0)
    require([d['ifname'] for d in json.loads(sp.check_output(['ip','-j','addr']))]==['lo'])
    require(sp.check_output(['stat','-f','-c','%T','/tmp']).strip()==b'tmpfs')
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    require(args.output!=args.custody and args.output.parent==args.custody.parent)
    parent=args.output.parent
    require(parent.resolve(strict=True)==parent and parent.is_relative_to('/mnt/stack') and len(parent.parts)>=5)
    require(parent.stat().st_uid==os.getuid() and stat.S_IMODE(parent.stat().st_mode)==0o700)
    require(sp.check_output(['findmnt','-no','SOURCE,FSTYPE','-T',parent]).split()==[b'/dev/sdb1',b'ext4'])
    require(os.access('/dev/kvm',os.W_OK) and args.image.resolve(strict=True)==args.image)
    # The admitted 580a8c3c rehearsal image predates the network projection.
    inv=export(args.bundle,schema=1)
    require(fingerprint(inv)==REVIEWED[args.sha256])
    spec=doctor.expected(args.bundle,'grafana')
    require(spec['image']==inv['units']['p0v3-vm-grafana']['image'])
    with ExitStack() as stack:
        lock=os.open(parent.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
        stack.callback(os.close,lock)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        stack.enter_context(vm.vm_slot(timeout=5))
        require(sp.run(['pgrep','-x','qemu-system-x86'],stdout=sp.DEVNULL).returncode==1)
        vm.admit(parent,elastic=True)
        standalone_image(args.image)
        fd=stack.enter_context(vm.reviewed_leaf_image(args.image,args.sha256,profile='sso'))
        args.output.mkdir(mode=0o700);args.custody.mkdir(mode=0o700)
        credentials=inputs(args.output,inv,soak=args.soak_72h)
        scratch=Path(stack.enter_context(tempfile.TemporaryDirectory(dir=args.output)))
        disk=scratch/'site.raw';firmware=scratch/'vars.fd'
        with disk.open('xb') as stream:stream.truncate(vm.DISK*1048576)
        sp.run(['/usr/sbin/mke2fs','-q','-F','-m','0','-L','P0SITE','-t','ext4',disk],check=True)
        shutil.copyfile(vm.FIRMWARE/'OVMF_VARS_4M.fd',firmware)
        provision_recovery(args.custody,args.output,site_disk_uuid(disk))
        result=boot(args,inv,spec,fd,disk,firmware,credentials)
    history.publish(args.output/'verified.json',encode(result))
    print('Doctor diagnostic complete; no qualification credit.')


if __name__=='__main__':
    main()

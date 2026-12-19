#!/usr/bin/python3 -IB
"""Isolated Worklane diagnostic. Optional local Keycloak driver; no public route or release credit."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'image'), str(ROOT/'qualification/full_stack'), str(ROOT/'workplace/guest')]
from elastic_memory import Controller, full_policy
from accounts import principal
sys.path.insert(0, str(Path(__file__).resolve().parent))
import terminal

accounts = {}


def run(*args, timeout=90, **kwargs):
    return sp.run(list(map(str, args)), check=True, timeout=timeout, **kwargs)


def seed(policy=None, peer_ca=None, *, native_services=False):
    ssh = Path('seed/ssh')
    ssh.mkdir(parents=True)
    if peer_ca:
        Path('seed/peer').mkdir(mode=0o755)
        shutil.copyfile(peer_ca, 'seed/peer/ca.pem')
        if native_services:
            names='auth websearch planka matrix social groupware mail donetick-native wiki files forgejo notebooks grafana firefly home jellyfin'
            Path('seed/peer/network.json').write_text(json.dumps(dict(domain='p0.home.arpa',services=names.split(),internet=None)))
    for target in ('ca', 'alice', 'bob', 'excluded', ssh/'host'):
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'disposable', '-f', target)
    shutil.copyfile('ca.pub', ssh/'user_ca.pub')
    Path('known').write_text('[127.0.0.1]:2222 ' + (ssh/'host.pub').read_text())
    rows = []
    if policy:
        shutil.copyfile('ca', ssh/'disposable_ca')
        (ssh/'policy.json').write_text(json.dumps(policy))
    else:
        (ssh/'initial-homes').write_bytes(b'disposable-static\n')
    for uid, name in enumerate(() if policy else ('alice', 'bob', 'excluded'), 10000):
        issuer = 'https://issuer.invalid/realms/fixture'
        subject = 'disposable-' + name
        rows.append(dict(name=name, uid=uid, issuer=issuer, sub=subject, enabled=name != 'excluded'))
        run('ssh-keygen', '-q', '-s', 'ca', '-I', 'diagnostic', '-n', principal(issuer, subject),
            '-V', '-30s:+30m', '-O', 'clear', '-O', 'permit-pty', name+'.pub')
    Path('seed/accounts.json').write_text(json.dumps(rows))
    # Two 6 GiB account homes plus two 8 GiB bounded Podman stores and ext4 overhead.
    run('truncate', '-s', '32G', 'work.raw')
    # The outer search namespace maps only the calling UID; even fakeroot's
    # chown(0) can fail with EINVAL there. Give only the offline formatter a
    # nested UID view of our own files. No host chown or mount, no capabilities.
    run('unshare','--user','--map-root-user','--','setpriv','--no-new-privs',
        '--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all',
        '/usr/sbin/mke2fs','-q','-t','ext4','-O','project','-d','seed','-L','P0WORK','work.raw')
    # mke2fs 1.47.2 initializes quota counters before copying -d files. Enable
    # accounting after population and check both before boot and after shutdown.
    run('/usr/sbin/tune2fs', '-Q', 'prjquota', 'work.raw')
    run('/usr/sbin/e2fsck', '-fn', 'work.raw')
    Path('ca').unlink()
    shutil.rmtree('seed')


def ssh(name, command, *, as_user=None, tty=False):
    return ['ssh', '-F', '/dev/null', '-p', '2222', '-tt' if tty else '-T', '-i', name,
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=3',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=known',
            accounts.get(as_user or name, as_user or name)+'@127.0.0.1', command]


def exercise(phase, peer=False, access=None):
    for _ in range(45):
        test = sp.run(ssh('alice', 'worklane list'), capture_output=True, timeout=75)
        if test.returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('certificate login unavailable: '+test.stderr.decode()[:180])
    print('SSH certificate accepted', flush=True)
    for cmd in (ssh('excluded','worklane list'), ssh('alice','worklane list',as_user='bob'),
                ssh('alice','id'), ssh('alice','worklane create ../invalid')):
        result = sp.run(cmd, capture_output=True, timeout=30)
        if result.returncode not in (1,255) or not (b'Permission denied' in result.stderr or b'worklane:' in result.stderr):
            raise RuntimeError('unexpected access decision')
    print('excluded, wrong subject, host shell and invalid name refused', flush=True)
    if phase == 'install':
        result = run(*ssh('alice','worklane create research'), stdout=sp.PIPE, timeout=300)
        lane_id = result.stdout.decode().strip().split()[1]
        Path('lane.id').write_text(lane_id)
        parked=run(*ssh('alice','worklane create parked'),stdout=sp.PIPE)
        Path('parked.id').write_text(parked.stdout.decode().strip().split()[1])
        run(*ssh('alice','worklane start parked'))
        if access:
            issuer,subject=access.actors['alice']
            if access.request('model-test',issuer=issuer,sub=subject)!={'delivered':True}:
                raise RuntimeError('synthetic lease not published')
            with terminal.Desktop(ssh('alice','worklane open parked',tty=True)) as desktop:
                desktop.focus(allow_new=True)
                terminal.model(desktop,True)
                desktop.send('echo parked > ~/parked && echo isolated-$(id -un)')
                desktop.wait('second home write','isolated-lane')
                desktop.detach()
            run(*ssh('alice','worklane start research'))
            result=access.request('limits-test',account=access.accounts['alice'])
            if result!={'bothActive':True,'aggregateThrottled':True,'aggregateMemory':True,'distinct':2}:
                raise RuntimeError('aggregate policy not witnessed: '+str(result))
            print('two simultaneous jobs: per-container limits, account memory and CPU throttling witnessed',flush=True)
        run(*ssh('alice','worklane stop parked'))
    else:
        lane_id = Path('lane.id').read_text()
    if access:
        from actor import bind
        bindings=Path('bindings')
        if phase=='install': bindings.mkdir(mode=0o700)
        owner=dict(zip(('issuer','sub'),access.actors['alice']))
        for label,uid in [('research',lane_id),('parked',Path('parked.id').read_text())]:
            actor,credentials=access.service(label)
            # Match the human handoff: wait past issuance, never relax guest token validation.
            access.issued()
            if (actor['issuer'],actor['sub']) in access.actors.values():
                raise RuntimeError('human subject reused')
            bind(bindings,uid,owner,actor,returning=phase=='restart')
            delivery=access.request('workload',owner=owner,name=label,lane=uid,
                                    operation='return' if phase=='restart' else 'commission',**credentials)
            if delivery!={'delivered':True}:
                raise RuntimeError('guest identity delivery failed: '+delivery.get('denied','unknown'))
            if label=='research': access.research=actor
            elif access.request('workload',owner=owner,name='research',lane=lane_id,operation='return',
                                **credentials)!={'denied':'PermissionError'}:
                raise RuntimeError('other lane proof not denied')
        print('two distinct Keycloak workload subjects verified against lane UUIDs',flush=True)
    listing = run(*ssh('alice','worklane list'), capture_output=True).stdout
    states = dict(line.split() for line in listing.splitlines())
    if states.get(b'parked') not in (b'exited', b'stopped'):
        raise RuntimeError('parked lane was not stopped')
    if b'research' not in states or (phase == 'restart' and states[b'research'] != b'running'):
        raise RuntimeError('lane missing or not restored')
    if run(*ssh('bob','worklane list'), capture_output=True).stdout.strip():
        raise RuntimeError('unexpected cross-account visibility')
    print('separate inventories', flush=True)
    if access and not peer and phase=='restart':
        result=access.request('verify-interruption',account=access.accounts['alice'],lane=Path('parked.id').read_text())
        if result!={'original':Path('parked.original').read_text()}:
            raise RuntimeError('stopped replacement recovery not confirmed')
        print('journal cleared, original stopped container and parked home retained',flush=True)
    terminal.check(ssh('alice', 'worklane open research', tty=True), lane_id, phase == 'restart', peer=peer, access=access)
    if phase == 'restart':
        run(*ssh('alice','worklane stop research'))
        replacement = run(*ssh('alice','worklane replace research dev'), stdout=sp.PIPE, timeout=600)
        if access:
            access.ensure_time('alice',120)
        if replacement.stdout.decode().strip() != 'research ' + lane_id:
            raise RuntimeError('replacement changed lane identity')
        terminal.check(ssh('alice','worklane open research',tty=True),lane_id,True,dev=True)
        run(*ssh('alice','worklane stop research'))
        run(*ssh('alice','worklane delete parked --confirm'))
        run(*ssh('alice','worklane delete research --confirm'))
        if run(*ssh('alice','worklane list'),capture_output=True).stdout.strip():
            raise RuntimeError('retired lane visible')


def static_home_args():
    # Only the disposable certificate-only install may create preallocated homes.
    values = {
        'workplace-static': Path(__file__).with_name('static_homes.py').read_bytes(),
        'systemd.extra-unit.workplace-static.service': b'''[Unit]
RequiresMountsFor=/work
After=systemd-logind.service workplace-peer.service
Before=ssh.service
[Service]
Type=oneshot
RemainAfterExit=yes
LoadCredential=workplace-static
ExecStart=/usr/bin/python3 -IB %d/workplace-static
''',
        'systemd.unit-dropin.ssh.service': b'[Unit]\nRequires=workplace-static.service\n',
    }
    return [arg for key, data in values.items() for arg in
            ('-smbios', 'type=11,value=io.systemd.credential.binary:'+key+'='+base64.b64encode(data).decode())]


def boot(image, phase, access=None, peer=None, *, board=None, native=False):
    if native and board is None: raise ValueError('missing native controller')
    if board is not None and (not access or peer is None or phase!='install'):
        raise ValueError('board exercise requires a paired installation')
    qmp = Path(phase+'.qmp')
    host, guest = socket.socketpair()
    args = ['qemu-system-x86_64', '-nodefaults', '-machine', 'q35,accel=kvm', '-cpu', 'host', '-smp', '4',
            *full_policy(8).arguments(), '-no-reboot', '-display', 'none', '-serial', 'file:'+phase+'.serial',
            '-drive', 'if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd',
            '-drive', 'if=pflash,format=raw,file=vars.fd',
            '-drive', f'if=virtio,format=qcow2,readonly=on,file={image}',
            '-drive', 'if=virtio,format=raw,file=work.raw',
            '-device', 'virtio-rng-pci', '-device', 'virtio-serial-pci', '-chardev', f'socket,id=mem,fd={guest.fileno()}',
            '-device', 'virtserialport,chardev=mem,name=net.p0.full-memory',
            '-netdev', 'user,id=private,restrict=on,hostfwd=tcp:127.0.0.1:2222-10.0.2.15:22',
            '-device', 'virtio-net-pci,netdev=private,mac=52:54:00:50:00:01',
            '-qmp', 'unix:'+str(qmp)+',server=on,wait=off']
    if access is None and phase == 'install':
        args.extend(static_home_args())
    fds=[guest.fileno()]
    if peer is not None:
        if peer.family != socket.AF_UNIX or peer.type != socket.SOCK_STREAM or peer.getsockname() or peer.getpeername():
            raise RuntimeError('requires a private socketpair')
        fds.append(peer.fileno())
        args.extend(['-netdev', f'socket,id=services,fd={peer.fileno()}',
                     '-device', 'virtio-net-pci,netdev=services,mac=52:54:00:50:00:02'])
    if access:
        from bound_ssh import link_args
        control, remote=socket.socketpair()
        control.settimeout(200 if native else 60)
        args.extend(link_args(remote.fileno(),board=board is not None,native=native))
        fds.append(remote.fileno())
    vm = sp.Popen(args, pass_fds=fds, stdin=sp.DEVNULL)
    guest.close()
    if access: remote.close()
    memory = Controller(8, Path(phase+'.mem'), qmp, host, vm.terminate)
    try:
        memory.start()
        for _ in range(120):
            if memory.working.wait(1) or vm.poll() is not None:
                break
        memory.check()
        if access:
            with control.makefile('rwb',buffering=0) as channel:
                access.login(channel)
                accounts.update(access.accounts)
                exercise(phase, peer is not None, access)
                if board is not None:
                    access.ensure_time('alice',120)
                    run(*ssh('alice','worklane start parked'))
                    board(access)
                    run(*ssh('alice','worklane stop parked'))
                if peer is None and phase=='install':
                    result=access.request('prepare-interruption',account=access.accounts['alice'],lane=Path('parked.id').read_text())
                    if 'original' not in result: raise RuntimeError('interruption setup failed: '+str(result))
                    Path('parked.original').write_text(result['original'])
                    print('stopped replacement interrupted after original rename',flush=True)
                if phase=='restart':
                    access.ensure_time('alice',60)
                    run(*ssh('alice','worklane create revocation'))
                    with terminal.Desktop(ssh('alice','worklane open revocation',tty=True)) as active:
                        active.focus(allow_new=True)
                        began=time.monotonic()
                        access.suspend('alice',ssh)
                        while time.monotonic()-began < 20:
                            try:
                                active.tmux('has-session')
                            except sp.CalledProcessError:
                                print('active SSH session ended within 20s',flush=True)
                                break
                            time.sleep(.2)
                        else:
                            raise RuntimeError('active session revocation deadline exceeded')
        else:
            exercise(phase, peer is not None)
    finally:
        if access: control.close()
        try:
            memory.stop()
            if vm.poll() is None:
                memory.trial._qmp('system_powerdown')
                vm.wait(140)
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait()
            host.close()
        # Record shutdown independently even when a journey assertion is propagating.
        # An abnormal QEMU exit must never yield a clean-stop marker.
        if vm.returncode:
            raise RuntimeError('guest did not stop cleanly')
        memory.check_finished()
        run('/usr/sbin/e2fsck', '-fn', 'work.raw')
        print('Workplace stopped and filesystem checked:',phase,flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    image = Path(sys.argv[1]).resolve(strict=True)
    parent = Path('/mnt/stack')
    if (os.getuid() == 0 or [name for _, name in socket.if_nameindex()] != ['lo'] or ',' in str(image)
            or not Path.cwd().is_relative_to(parent) or not os.path.ismount(parent)
            or shutil.disk_usage('.').free < 178 * 1024**3 or list(Path.cwd().iterdir())):
        raise SystemExit('requires nonroot isolated network, empty /mnt/stack scratch and 178 GiB free')
    from workplace_plan import manifest
    plan=manifest()
    with image.open('rb') as stream:
        pin=hashlib.file_digest(stream,'sha256').hexdigest()
    print('diagnostic image',pin,flush=True)
    print('development plan',plan['planSha256'],'runner',plan['runnerSha256'],flush=True)
    with Path('attempt.json').open('x') as out:
        json.dump({'control':'workplace','issuerFixture':len(sys.argv)==3,'imageSha256':pin,'plan':plan},out,indent=2)
    shutil.copyfile('/usr/share/OVMF/OVMF_VARS_4M.fd','vars.fd')
    if len(sys.argv)==3:
        import issuer
        from bound_ssh import Access
        with issuer.fixture(Path(sys.argv[2]).resolve(strict=True),actors=True) as (policy,prove,service):
            seed(policy)
            access=Access(policy,prove)
            access.service=service
            boot(image,'install',access)
            boot(image,'restart',access)
    elif len(sys.argv)==2:
        seed()
        boot(image, 'install')
        boot(image, 'restart')
    else:
        raise SystemExit('usage: diagnostic.py IMAGE [KEYCLOAK_HOME]')

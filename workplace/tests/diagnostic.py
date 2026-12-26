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
from ovmf_test import os_drive
from accounts import principal
sys.path.insert(0, str(Path(__file__).resolve().parent))
import terminal

accounts = {}


def run(*args, timeout=90, **kwargs):
    return sp.run(list(map(str, args)), check=True, timeout=timeout, **kwargs)


def seed(policy=None, peer_ca=None, *, native_services=False, sibling=False, sibling_mfa=False, sibling_app=None, sibling_inspect=False,real_search=False,private_cycle=False,upstream=False):
    if upstream and not private_cycle:raise ValueError('upstream requires the integrated cycle')
    if private_cycle and not (sibling_mfa and sibling_app=='private-native'):
        raise ValueError('private cycle needs the issued mixed application fixture')
    if real_search!=(sibling_app=='searxng'):raise ValueError('separate sibling search authorization required')
    if sibling_inspect and (not sibling or sibling_mfa or sibling_app):
        raise ValueError('isolated inspection fixture required')
    if sibling_app is not None:
        from sibling_client import ORIGINS, PRIVATE
        if not sibling or (sibling_mfa and not private_cycle) or sibling_app not in (*ORIGINS,PRIVATE,'searxng'):
            raise ValueError('dedicated application pair required')
    if sibling_mfa and not sibling:
        raise ValueError('MFA rehearsal needs an isolated sibling pair')
    if sibling and (policy or not peer_ca or native_services):
        raise ValueError('certificate-only pair requires isolated peer trust')
    group=bool(sibling_app and sibling_app==PRIVATE)
    names=('caowner','capeer','excluded') if sibling else ('alice','bob','excluded')
    ssh = Path('seed/ssh')
    ssh.mkdir(parents=True)
    if peer_ca:
        Path('seed/peer').mkdir(mode=0o755)
        shutil.copyfile(peer_ca, 'seed/peer/ca.pem')
        if sibling_app:
            services=sorted(set(ORIGINS.values())) if sibling_app==PRIVATE else [
                'websearch' if sibling_app=='searxng' else ORIGINS[sibling_app]]
            if upstream:services.append('websearch')
            profile=dict(domain='p0.home.arpa',services=['auth',*services],internet=None)
            Path('seed/peer/network.json').write_text(json.dumps(profile))
        if native_services:
            apps='auth websearch planka matrix social groupware mail donetick-native wiki files forgejo notebooks grafana firefly home jellyfin'
            Path('seed/peer/network.json').write_text(json.dumps(dict(domain='p0.home.arpa',services=apps.split(),internet=None)))
    for target in ('ca', *names, ssh/'host'):
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'disposable', '-f', target)
    shutil.copyfile('ca.pub', ssh/'user_ca.pub')
    Path('known').write_text(('10.77.0.2 ' if sibling else '[127.0.0.1]:2222 ') + (ssh/'host.pub').read_text())
    rows = []
    if policy:
        shutil.copyfile('ca', ssh/'disposable_ca')
        (ssh/'policy.json').write_text(json.dumps(policy))
    else:
        (ssh/'initial-homes').write_bytes(b'disposable-static\n')
    for uid, name in enumerate(() if policy else names, 10000):
        issuer = 'https://issuer.invalid/realms/fixture'
        subject = 'disposable-' + name
        if sibling_mfa or sibling_inspect:
            import uuid
            issuer='https://localhost:18443/realms/workplace' if sibling_mfa else 'https://auth.p0.home.arpa/realms/p0v3'
            subject=str(uuid.uuid4())
        rows.append(dict(name=name, uid=uid, issuer=issuer, sub=subject, enabled=name != 'excluded'))
        # No pre-signed member certificate on the MFA path. A separate
        # disabled certificate tests the SSH restriction independently of OIDC.
        if (group and not private_cycle) or (sibling_mfa and name!='excluded'):continue
        run('ssh-keygen', '-q', '-s', 'ca', '-I', 'diagnostic', '-n', principal(issuer, subject),
            '-V', '-30s:+30m', '-O', 'clear', '-O', 'permit-pty', name+'.pub')
    if sibling:
        Path('seed/peer/assurance.json').write_text(json.dumps(rows[:2]))
        Path('seed/peer/assurance.json').chmod(0o600)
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
    if sibling_inspect:
        owner=rows[0]
        authority=sp.check_output(['ssh-keygen','-lf','ca.pub'],text=True).split()[1]
        pin=dict(issuer=owner['issuer'],sub=owner['sub'],uid=owner['uid'],authority=authority,
                 hostKey=' '.join(Path('known').read_text().split()[1:3]))
        Path('read-pin.json').write_text(json.dumps(pin))
        Path('ca').rename('read-authority')
    elif sibling_mfa or group:
        Path('ca').rename('disposable-ca')
        Path('pins.json').write_text(json.dumps(rows))
    else:
        Path('ca').unlink()
    shutil.rmtree('seed')


def ssh(name, command, *, as_user=None, tty=False):
    return ['ssh', '-F', '/dev/null', '-p', '2222', '-tt' if tty else '-T', '-i', name,
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=3',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=known',
            accounts.get(as_user or name, as_user or name)+'@127.0.0.1', command]


def device_state(expected=None):
    digest = terminal.device_digest(ssh('alice','worklane open research',tty=True))
    if expected is not None and digest!=expected:
        raise RuntimeError('Matrix device changed across lane transition')
    return digest


def exercise(phase, peer=False, access=None, *, linked=False):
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
    terminal.check(ssh('alice', 'worklane open research', tty=True), lane_id, phase == 'restart', peer=peer or linked, access=access)
    if phase == 'restart':
        checkpoint = getattr(access,'device_checkpoint',None)
        if checkpoint is not None:
            device_state(checkpoint)
        run(*ssh('alice','worklane stop research'))
        replacement = run(*ssh('alice','worklane replace research dev'), stdout=sp.PIPE, timeout=600)
        if access:
            access.ensure_time('alice',120)
        if replacement.stdout.decode().strip() != 'research ' + lane_id:
            raise RuntimeError('replacement changed lane identity')
        terminal.check(ssh('alice','worklane open research',tty=True),lane_id,True,dev=True)
        if checkpoint is not None:
            device_state(checkpoint)
            if hasattr(access,'device_recovery'):
                witness=access.device_recovery
                del access.device_recovery
                if access.request('device-read',name='research',**witness)!={'verified':True}:
                    raise RuntimeError('recovered device cannot read original ciphertext')
                access.decryption_verified=True
            access.device_verified = True
        run(*ssh('alice','worklane stop research'))
        run(*ssh('alice','worklane delete parked --confirm'))
        run(*ssh('alice','worklane delete research --confirm'))
        if run(*ssh('alice','worklane list'),capture_output=True).stdout.strip():
            raise RuntimeError('retired lane visible')


def static_home_args(*, revoke=False, sibling_app=None, agent=False, issued=False,real_search=False,private_cycle=False,upstream=False,linked_guard=False):
    if linked_guard and sibling_app!='matrix':raise ValueError('unexpected linked guard')
    if upstream and not private_cycle:raise ValueError('issued integrated installation required')
    if private_cycle and sibling_app!='private-native':raise ValueError('issued native installation required')
    if real_search!=(sibling_app=='searxng'):raise ValueError('separate sibling search authorization required')
    if issued and (not agent or revoke or sibling_app):raise ValueError('separate issuer cycle required')
    if agent and (revoke or sibling_app is not None):raise ValueError('separate provider fixture required')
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
    if sibling_app is not None:
        from sibling_client import ORIGINS, PRIVATE
        if revoke or sibling_app not in (*ORIGINS,PRIVATE,'searxng'):raise ValueError('separate sibling fixture required')
        key='systemd.extra-unit.workplace-static.service'
        values[key]=values[key].replace(b'LoadCredential=workplace-static',b'LoadCredential=workplace-static\nLoadCredential=workplace-client')
        # Bind the accepted application before boot, never from the SSH input.
        source=Path(__file__).with_name('sibling_client.py').read_bytes()
        if sibling_app in ('matrix',PRIVATE):
            # Keep optional lane-only imports out of host-side --prepare. The
            # verifier is the same read-only witness as in the cold cut.
            from textwrap import indent
            signing=Path(__file__).with_name('matrix_signing.py').read_text()
            recovery=(Path(__file__).resolve().parents[2]/'qualification/integrity/restore_device.py').read_text()
            source+=b"\ndef matrix_helpers():\n    __name__='sibling_matrix'\n"
            source+=indent(signing+'\n'+recovery+'\nreturn commission,verify\n','    ').encode()
        if private_cycle:
            from sibling_agent import issued_owner
            raw=Path('cycle-pins.json').read_bytes();rows=json.loads(raw)
            issued_owner(rows,rows[:2],raw)
            values['cycle-pins']=raw
            values['cycle-check']=Path(__file__).with_name('sibling_agent.py').read_bytes()
            values[key]=values[key].replace(b'LoadCredential=workplace-client',
                b'LoadCredential=workplace-client\nLoadCredential=cycle-pins\nLoadCredential=cycle-check')
            identities={r['name']:(r['issuer'],r['sub']) for r in rows[:2]}
            source+=f'\nISSUED={identities!r}\nUPSTREAM={upstream!r}\n'.encode()
        # Root-staged only for the linked Matrix test. It is not a request
        # field or an option accepted by the installed Worklane client.
        if linked_guard:source+=b'\nLINKED_GUARD=True\n'
        values['workplace-client']=source+f'\nentry({sibling_app!r})\n'.encode()
    if issued:
        return issued_args(values,False)
    if revoke or agent:
        name='workplace-agent' if agent else 'workplace-withdraw'
        values['systemd.unit-dropin.ssh.service']+=f'Wants={name}.service\n'.encode()
        values[name]=Path(__file__).with_name('sibling_agent.py' if agent else 'sibling_suspend.py').read_bytes()
        values[f'systemd.extra-unit.{name}.service']=f'''[Unit]
After=ssh.service
RequiresMountsFor=/work
[Service]
Type=exec
LoadCredential={name}
ExecStart=/usr/bin/python3 -IB %d/{name}
'''.encode()
    return [arg for key, data in values.items() for arg in
            ('-smbios', 'type=11,value=io.systemd.credential.binary:'+key+'='+base64.b64encode(data).decode())]


def issued_args(values,restart,*,private_cycle=False,upstream=False):
    if upstream and not private_cycle:raise ValueError('issued integrated boot required')
    # These identities are the reviewed seed, not values reported over SSH.
    from sibling_agent import issued_owner
    raw=Path('cycle-pins.json').read_bytes()
    rows=json.loads(raw)
    issued_owner(rows,rows[:2],raw)
    name='workplace-withdraw' if restart else 'workplace-agent'
    key='systemd.unit-dropin.ssh.service'
    values[key]=values.get(key,b'[Unit]\n')+f'Wants={name}.service\n'.encode()
    values['cycle-pins']=raw
    values[name]=Path(__file__).with_name('sibling_suspend.py' if restart else 'sibling_agent.py').read_bytes()
    if restart:values['cycle-check']=Path(__file__).with_name('sibling_agent.py').read_bytes()
    extra='LoadCredential=cycle-check\n' if restart else ''
    mode='issued'
    if private_cycle:
        from sibling_client import ORIGINS
        mode='private-cycle'
        services=['auth',*sorted(set(ORIGINS.values()))]
        if upstream:services.append('websearch')
        values['cycle-network']=json.dumps(dict(domain='p0.home.arpa',services=services,internet=None)).encode()
        extra+='LoadCredential=cycle-network\n'
        # No client connections to Services during either lifecycle boot.
        # This is additive to the normal workplace egress/filter rules.
        values['cycle-deny']=b'table inet ca_cycle {\n chain offline {\n type filter hook output priority -5; policy accept;\n meta skuid 10000-19999 drop\n }\n}\n'
        values[key]+=b'Requires=cycle-offline.service\nAfter=cycle-offline.service\n'
        values['systemd.extra-unit.cycle-offline.service']=b'''[Unit]
Requires=workplace-peer.service
After=workplace-peer.service
Before=ssh.service
[Service]
Type=oneshot
RemainAfterExit=yes
LoadCredential=cycle-deny
ExecStart=/usr/sbin/nft -f %d/cycle-deny
ExecStartPost=/usr/bin/install -m0444 /dev/null /run/workplace/cycle-isolated
'''
    values[f'systemd.extra-unit.{name}.service']=f'''[Unit]
After=ssh.service
RequiresMountsFor=/work
[Service]
Type=exec
LoadCredential={name}
LoadCredential=cycle-pins
{extra}ExecStart=/usr/bin/python3 -IB %d/{name} {mode}
'''.encode()
    return [arg for key,data in values.items() for arg in
            ('-smbios','type=11,value=io.systemd.credential.binary:'+key+'='+base64.b64encode(data).decode())]


def retained_args(*,private_cycle=False,upstream=False):
    if upstream and not private_cycle:raise ValueError('issued integrated return required')
    # No account setup, native grant handler, network client or new device
    # provisioning on the second boot. Only the local read-only witness.
    witness=(Path(__file__).resolve().parents[2]/'qualification/integrity/restore_device.py').read_bytes()
    values={'workplace-retained':b'''import os,sys
if (os.getuid()!=1000 or sys.argv!=['-c'] or not os.statvfs('/').f_flag & os.ST_RDONLY
        or not os.environ.get('P0_LANE_ID') or sys.stdin.isatty()):raise SystemExit(1)
'''+witness,
            'systemd.extra-unit.workplace-retained.service':b'''[Unit]
Requires=workplace-peer.service
After=workplace-peer.service
Before=ssh.service
[Service]
Type=oneshot
LoadCredential=workplace-retained
ExecStart=/usr/bin/install -m0444 %d/workplace-retained /run/workplace/sibling-client.py
''',
            'systemd.unit-dropin.ssh.service':b'[Unit]\nRequires=workplace-retained.service\nAfter=workplace-retained.service\n'}
    if private_cycle:return issued_args(values,False,private_cycle=True,upstream=upstream)
    return [arg for key,data in values.items() for arg in
            ('-smbios','type=11,value=io.systemd.credential.binary:'+key+'='+base64.b64encode(data).decode())]


def wait_memory(memory,vm):
    # A valid guest handshake is one transition. Partial bytes, repeated
    # reads, host pressure and activity on the Services peer are not.
    deadline=time.monotonic()+(600 if memory.supervised else 120)
    attached=False
    while True:
        hello=memory.hello_at;now=time.monotonic()
        if memory.supervised and not attached and hello is not None:
            if hello>=deadline or hello>now:raise TimeoutError('late Workplace hello')
            deadline=hello+600;attached=True
        if now>=deadline:raise TimeoutError('Workplace memory start stalled')
        if memory.failure is not None:memory.check()
        if vm.poll() is not None:raise RuntimeError('Workplace exited before memory start')
        if memory.working.is_set():
            memory.check();return
        memory.working.wait(min(1,deadline-now))


def flight_args(fd):
    # Volatile boot-only recorder. No additional disk, guest account, network
    # listener, application credentials or dependency on the Services guest.
    import zlib
    source=(Path(__file__).resolve().parents[2]/'qualification/journey_core/flight_guest.py').read_bytes()
    code=b'import zlib\nexec(zlib.decompress('+repr(zlib.compress(source,9)).encode()+b'))\n'
    values={'p0-flight-code':code,
            'systemd.unit-dropin.multi-user.target':b'[Unit]\nWants=p0-work-flight.service\n',
            'systemd.extra-unit.p0-work-flight.service':b'''[Unit]
DefaultDependencies=no
ConditionPathExists=!/etc/initrd-release
After=systemd-journald.service local-fs.target
Before=workplace-peer.service shutdown.target
Conflicts=shutdown.target
[Service]
ImportCredential=p0-flight-code
CPUAccounting=yes
MemoryAccounting=yes
IOAccounting=yes
ExecStart=/usr/bin/python3 -IB %d/p0-flight-code
KillMode=mixed
StandardOutput=null
StandardError=null
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/run
'''}
    return ['-chardev',f'socket,id=flight,fd={fd}',
            '-device','virtserialport,chardev=flight,name=net.p0.flight',
            *(arg for key,value in values.items() for arg in
              ('-smbios','type=11,value=io.systemd.credential.binary:'+key+'='+base64.b64encode(value).decode()))]


def boot(image, phase, access=None, peer=None, *, flight=None, board=None, native=False, sibling=None, revoke=False, sibling_app=None,
         inspection=False, agent=False, retained=False, issued=False, restored=False,real_search=False,private_cycle=False,upstream=False):
    if upstream and not private_cycle:raise ValueError('issued integrated cycle required')
    if private_cycle and (not sibling or revoke or inspection or agent or restored or real_search or
            (phase=='install' and (sibling_app!='private-native' or retained or issued)) or
            (phase=='restart' and (sibling_app or retained==issued))):
        raise ValueError('invalid combined private boot')
    if real_search!=(sibling_app=='searxng'):raise ValueError('separate sibling search authorization required')
    if restored and not retained:raise ValueError('cold return needs the retained-device witness')
    if issued and (not sibling or revoke or sibling_app or inspection or agent or retained):
        raise ValueError('separate disposable issuer cycle required')
    if retained and (not sibling or phase!='restart' or inspection):
        raise ValueError('requires separate returning device check')
    if inspection and (not sibling or phase!='restart'):
        raise ValueError('inspection requires a returning sibling pair')
    if (revoke or agent or sibling_app is not None) and (not sibling or phase!='install'):
        raise ValueError('requires a disposable sibling install')
    if sibling and (peer is None or access or native or board or phase not in ('install','restart')):
        raise ValueError('independent sibling fixture required')
    if native and board is None: raise ValueError('missing native controller')
    if board is not None and (not access or peer is None or phase!='install'):
        raise ValueError('board exercise requires a paired installation')
    evidence='device-return' if private_cycle and retained else phase
    qmp = Path(evidence+'.qmp')
    disk='restored.raw' if restored else 'work.raw'
    os_root=Path.cwd()
    if restored:
        os_root=os_root/'restored-os'
        os_root.mkdir(mode=0o700)
        if Path(disk).samefile('work.raw') or Path(disk).is_symlink():raise ValueError('requires independent restore')
    host, guest = socket.socketpair()
    args = ['qemu-system-x86_64', '-nodefaults', '-machine', 'q35,accel=kvm', '-cpu', 'host', '-smp', '4',
            *full_policy(8).arguments(), '-no-reboot', '-display', 'none', '-serial', 'null' if sibling else 'file:'+phase+'.serial',
            '-drive', 'if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd',
            '-drive', 'if=pflash,format=raw,file='+('restored-vars.fd' if restored else 'vars.fd'),
            '-drive', os_drive(os_root, image, 'install' if restored else phase),
            '-drive', 'if=virtio,format=raw,file='+disk,
            '-device', 'virtio-rng-pci', '-device', 'virtio-serial-pci', '-chardev', f'socket,id=mem,fd={guest.fileno()}',
            '-device', 'virtserialport,chardev=mem,name=net.p0.full-memory',
            '-qmp', 'unix:'+str(qmp)+',server=on,wait=off']
    if sibling is None:
        args.extend(['-netdev', 'user,id=private,restrict=on,hostfwd=tcp:127.0.0.1:2222-10.0.2.15:22',
                     '-device', 'virtio-net-pci,netdev=private,mac=52:54:00:50:00:01'])
    if access is None and phase == 'install':
        args.extend(static_home_args(revoke=revoke,sibling_app=sibling_app,agent=agent or issued,issued=issued,real_search=real_search,private_cycle=private_cycle,upstream=upstream,linked_guard=flight is not None))
    if issued and phase=='restart':args.extend(issued_args({},True,private_cycle=private_cycle,upstream=upstream))
    if retained:args.extend(retained_args(private_cycle=private_cycle,upstream=upstream))
    if sibling and not inspection:
        # Volatile, test-boot-only authority. Never infer mutation permission
        # from the work disk, an SSH certificate or the presence of a NIC.
        unit=b'[Service]\nExecStartPost=/usr/bin/install -m0444 /dev/null /run/workplace/disposable-sibling\n'
        key='type=11,value=io.systemd.credential.binary:systemd.unit-dropin.workplace-peer.service='
        args.extend(['-smbios',key+base64.b64encode(unit).decode()])
    if flight is not None:
        if not sibling or not (sibling_app=='matrix' or restored):raise ValueError('invalid recorder scope')
        args.extend(flight_args(flight.fileno()))
    if sum(len(arg.encode())+1 for arg in args if arg.startswith('type=11,'))>65525:
        raise ValueError('oversized disposable Workplace credentials')
    fds=[guest.fileno()]
    if flight is not None:fds.append(flight.fileno())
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
        args.extend(link_args(remote.fileno(),board=board is not None,native=native,
                              recovery=phase=='restart' and hasattr(access,'device_recovery')))
        fds.append(remote.fileno())
    vm = sp.Popen(args, pass_fds=fds, stdin=sp.DEVNULL)
    guest.close()
    if access: remote.close()
    memory = Controller(8, Path(evidence+'.mem'), qmp, host, vm.terminate)
    try:
        memory.supervised=flight is not None
        memory.start()
        wait_memory(memory,vm)
        if sibling:
            sibling()
            memory.check()
        elif access:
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
                # ACPI command acknowledged. Only exit completes this final
                # operation; there is no credit for recorder or peer traffic.
                vm.wait(600 if flight is not None else 140)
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
        run('/usr/sbin/e2fsck', '-fn', disk)
        print('Workplace stopped and filesystem checked:','restore' if restored else phase,flush=True)


def cycle(image, runtime=None, *, progress=lambda phase: None):
    """Standalone diagnostic only, not CA or a Services-linked exercise."""
    shutil.copyfile('/usr/share/OVMF/OVMF_VARS_4M.fd','vars.fd')
    def phases(access=None):
        for phase in ('install','restart'):
            progress(phase)
            boot(image,phase,access)
    if runtime is None:
        seed()
        phases()
    else:
        import issuer
        from bound_ssh import Access
        with issuer.fixture(runtime,actors=True) as (policy,prove,service):
            seed(policy)
            access=Access(policy,prove)
            access.service=service
            phases(access)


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
    if len(sys.argv) not in (2,3):
        raise SystemExit('usage: diagnostic.py IMAGE [KEYCLOAK_HOME]')
    cycle(image,Path(sys.argv[2]).resolve(strict=True) if len(sys.argv)==3 else None)

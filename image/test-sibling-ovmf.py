#!/usr/bin/python3 -IB
"""Boot two isolated appliances. The actual certificate/Worklane client runs in Services.

Disposable identity and transport rehearsal, not application or release credit.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'workplace/tests')]
import diagnostic
from workplace_plan import (INTEGRATED_HANDOFFS, INSPECTION, INTEGRATED_CYCLE, MATRIX_CUTS, MATRIX_REBOOT, MATRIX_RESTORE, PRIVATE_CYCLE, PRIVATE_NATIVE,
                            SEARCH, SEARCH_JOURNEY, SIBLING_POLICIES, sibling_authority, sibling_site, sibling_suite)
from ovmf_test import boot, digest, FIRMWARE, need


def project(line):
    line = line.removesuffix('\r')
    categories = ('network|image|transport|handoff|launch|teardown|owner|peer|excluded|mismatch|shell|'
                  'create|start|running|isolation|other|desktop|reopen|replace|developer|stop|delete|clean|complete|'
                  'withdraw|disconnect|revoked|unaffected|parked|limits|separation|site|fixture|before|write|after|witness|receipt|'
                  'issue|models|renew|clear|cleared|confinement|search-(budget|budget-client|broker)|ssh-(host|denied|busy|state|entry|link|command|reply|timeout)|'
                  'enroll|issuer|discovery|password|otp|callback|browser|subject|membership|sign|line-[1-9][0-9]{0,2}')
    categories+='|fixture-(?:render|inputs|channel|ready|skip|offer|home|clean|done)(?:-[1-4]-[1-9][0-9]{0,3})?'
    categories+='|(?:handoff|launch|witness|owner|create|start|browser|before|write|after|checkpoint|stop|delete|clean)-(?:'+'|'.join(map(re.escape,INTEGRATED_HANDOFFS))+')'
    if re.fullmatch('P0-SIBLING (passed|failed ('+categories+'))',line):
        return line
    return None


def provision_read(payload,*,installed=False):
    # Only this disposable fixture issuer knows the signing key. The inspection
    # grant contains no original identity, host or lane bindings to enroll from.
    pin=json.loads(Path('read-pin.json').read_bytes())
    principal=diagnostic.principal(pin['issuer'],pin['sub'])
    # The full graph may need several minutes to start. Reserve one future
    # five-minute slot rather than extending the certificate or retrying SSH.
    start=int(time.time())+(540 if installed else -10)
    until=start+300
    sp.run(['ssh-keygen','-q','-t','ed25519','-N','','-C','inspection','-f','read'],check=True)
    sp.run(['ssh-keygen','-q','-s','read-authority','-I','ca-read','-n',principal,'-V',f'0x{start:x}:0x{until:x}',
            '-O','clear','read.pub'],check=True)
    Path('read-authority').unlink()
    grant=dict(until=until,key=Path('read').read_text(),certificate=Path('read-cert.pub').read_text())
    Path('read').unlink()
    Path('grant.json').write_text(json.dumps(grant))
    sp.run(['tar','-cf',payload,'grant.json',*(['read-pin.json'] if installed else [])],check=True)
    Path('grant.json').unlink()


def commission(app,work):
    sys.path.insert(0,str(HERE.parent/'qualification/journey_core'))
    from disposable_vm import fixture_inputs
    if app in (PRIVATE_NATIVE,PRIVATE_CYCLE,INTEGRATED_CYCLE,INSPECTION[0]):direct,roster=False,['--workplace-roster']
    else:direct,roster,*_=fixture_inputs(sibling_suite('matrix' if app in MATRIX_CUTS else app))
    notice=work/'notice'; notice.write_text('Disposable browser test site.\n')
    policy=work/'commission'
    sp.run([HERE/'build-profile.sh','policy','--owner-login','labowner','--owner-email','labowner@p0.invalid',
            '--planka-notice',notice,'--decline-qbittorrent-notice',
            *([] if direct else ['--private-owner-mail']),*roster,policy],check=True)
    public={'p0-commission-v1':policy.read_bytes(),'p0-ca-disposable':b'fresh-v1','p0-ca-sibling':sibling_authority(app)}
    if app in (PRIVATE_NATIVE,PRIVATE_CYCLE):
        public.update(dict.fromkeys(('p0-ca-journey','p0-ca-disruptive'),b'workplace.private'))
    if app in (SEARCH,INTEGRATED_CYCLE):
        journey=SEARCH_JOURNEY if app==SEARCH else b'workplace.integrated'
        public.update(dict.fromkeys(('p0-ca-journey','p0-ca-disruptive'),journey))
        public['p0-ca-search']=SEARCH_JOURNEY+b' upstream-web-v2'
    if app in MATRIX_CUTS:public['p0-ca-disruptive']=('workplace.matrix.'+MATRIX_CUTS[app]).encode('ascii')
    if app==INSPECTION[0]:public['p0-ca-disruptive']=b'workplace.read-lane.setup'
    need(sibling_site(app,public),'unreviewed disposable roster')
    return public


def returning_device(workplace,peer,services_boot,*,issued=False,recovery=None,recorder=None,advance=None):
    def boot(phase,observer,options):
        if recorder is None:
            return diagnostic.boot(workplace,phase,peer=peer,sibling=observer,**options)
        with recorder('workplace-'+phase) as port:
            diagnostic.boot(workplace,phase,peer=peer,sibling=observer,flight=port,**options)
    # Keep the original Services VM, disk and socket alive. Only a fixed
    # parked signal crosses the observer boundary, never the device or issuer payload.
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    need(not issued or recovery is None,'independent recovery and issuer exercises required')
    parked=Event();returned=Event()
    marker='P0-CYCLE parked' if issued else 'P0-RESTORE parked' if recovery is not None else 'P0-DEVICE parked'
    def observe(line):
        if line.removesuffix('\r')==marker:
            need(not parked.is_set(),'duplicate sibling cut')
            parked.set()
            return marker
        value=project(line)
        if value=='P0-SIBLING passed':need(returned.is_set(),'premature device completion')
        return value
    with ThreadPoolExecutor(max_workers=1) as pool:
        def install():
            nonlocal session
            session=pool.submit(services_boot,observe)
            while not parked.wait(.25):
                if session.done():
                    session.result()
                    raise RuntimeError('missing device cut')
        def restart():
            need(not session.done(),'lost original Services session')
            returned.set()
            session.result()
        session=None
        first,last=({'issued':True},{'issued':True}) if issued else ({'sibling_app':'matrix'},{'retained':True})
        boot('install',install,first)
        if recovery is not None:
            # The first VM is shut down and fsck has succeeded. Services
            # remains live; neither that VM nor its tmpfs is backed up here.
            from site_recovery_test_support import cold_copy,file_identity
            root=Path.cwd();source=root/'work.raw'
            cut=file_identity(source),digest(source)
            restored,original,pin=cold_copy(root,source,420,expected_cut=cut,recovery=recovery,
                                            compress=True,workplace=True,advance=advance)
            need((original,pin)==cut and restored==root/'restored.raw' and not session.done(),
                 'unverified cold Workplace transition')
            shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd','restored-vars.fd')
            last['restored']=True
        boot('restart',restart,last)
        if recovery is not None:
            need(file_identity(source)==original and digest(source)==pin,'original Workplace disk changed')


def private_boots(workplace,peer,services_boot,*,upstream=False):
    # One long-lived Services worker. A new Workplace process can be started
    # only after its predecessor has exited normally and passed filesystem checks.
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    cuts=('P0-DEVICE parked','P0-CYCLE parked')
    events=[Event(),Event()];admitted=[0]
    def observe(line):
        text=line.removesuffix('\r')
        if text in cuts:
            index=cuts.index(text)
            need(admitted[0]==index and not events[index].is_set(),'unexpected private cut')
            events[index].set()
            return text
        value=project(line)
        if value=='P0-SIBLING passed':need(admitted[0]==2,'premature private completion')
        return value
    with ThreadPoolExecutor(max_workers=1) as pool:
        session=None
        def step(index):
            nonlocal session
            if not index:session=pool.submit(services_boot,observe)
            else:need(not session.done(),'lost original Services session')
            admitted[0]=index
            if index==2:return session.result()
            while not events[index].wait(.25):
                if session.done():
                    session.result()
                    raise RuntimeError('missing private cut')
        opts={'upstream':True} if upstream else {}
        diagnostic.boot(workplace,'install',peer=peer,sibling=lambda:step(0),sibling_app=PRIVATE_NATIVE,private_cycle=True,**opts)
        diagnostic.boot(workplace,'restart',peer=peer,sibling=lambda:step(1),retained=True,private_cycle=True,**opts)
        diagnostic.boot(workplace,'restart',peer=peer,sibling=lambda:step(2),issued=True,private_cycle=True,**opts)


@contextlib.contextmanager
def sibling_workspaces(scratch, workplace_ssd, matrix_restore):
    """Separate the two writable trees without moving custody or the Services site."""
    if workplace_ssd is not None:
        from site_recovery_test_support import require_ssd, recovery_store
        require_ssd(workplace_ssd, separate_from=scratch)
        # Original, encrypted archive, independent restored P0WORK and margin.
        need(shutil.disk_usage(workplace_ssd).free >= (3*32+14)<<30,'need 110 GiB for Workplace recovery')
        recovery_store(matrix_restore,scratch,workplace_ssd)
    with contextlib.ExitStack() as cleanup:
        def private_work(parent):
            directory=Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir=parent,prefix='siblings-')))
            # Do not inherit ACLs into keys, restored disks or mke2fs input.
            if 'system.posix_acl_default' in os.listxattr(directory):
                os.removexattr(directory,'system.posix_acl_default')
            directory.chmod(0o700)
            return directory

        services=private_work(scratch)
        workplace=services if workplace_ssd is None else private_work(workplace_ssd)
        with contextlib.chdir(workplace):
            yield services,workplace


def exercise(services, workplace, scratch, service_pin, workplace_pin, lifecycle=False, mfa=False, revoke=False,
             native=None, inspect=False, agent=False, private_native=False, matrix_reboot=False, installed_inspect=False,
             disruptive=False,cycle=False,matrix_restore=None,real_search=False,isolated_search=None,private_cycle=False,integrated_real_search=False,develop=None,
             workplace_ssd=None):
    restoring=matrix_restore is not None
    need(workplace_ssd is None or restoring,'separate Workplace SSD requires Matrix restore')
    device_cut=matrix_reboot or restoring
    need(sum((lifecycle,mfa,revoke,native is not None,inspect,agent,private_native,matrix_reboot,restoring,installed_inspect,cycle,real_search,private_cycle,integrated_real_search))<=1,
         'independent disposable rehearsals required')
    need(native is None or native in SIBLING_POLICIES,'unsupported native exercise')
    editor=None
    if develop is not None:
        need(native is not None,'only an individual native client may be edited')
        sys.path.insert(0,str(HERE.parent/'qualification/journey_core'))
        from development import Input, FINISHED
        editor=Input(native,'native',develop)
    upstream=real_search or integrated_real_search
    combined=private_cycle or integrated_real_search
    need((combined or private_native or device_cut or installed_inspect or cycle or real_search)==disruptive,'separate --disruptive authorization required')
    need(upstream==(isolated_search is not None),'isolated connector required only for real search')
    if upstream:
        from search_isolation import isolated,connector
        need(not os.environ.get('SSLKEYLOGFILE') and isolated(),'isolated real search required')
        connect=connector(isolated_search)
        native=SEARCH
    if cycle or combined:mfa=True
    if combined:native=INTEGRATED_CYCLE if integrated_real_search else PRIVATE_CYCLE
    if installed_inspect:inspect=True
    if private_native:native=PRIVATE_NATIVE
    if device_cut:native=MATRIX_RESTORE if restoring else MATRIX_REBOOT
    services, workplace, scratch = [p.resolve(strict=True) for p in (services,workplace,scratch)]
    need(os.geteuid()!=0 and shutil.disk_usage(scratch).free>=178<<30,'private sibling scratch required')
    def check():
        need(digest(services)==service_pin and digest(workplace)==workplace_pin,'reviewed template pair required')
    check()
    with sibling_workspaces(scratch,workplace_ssd,matrix_restore) as (services_work,work):
        # Placeholder for idle lanes. A native task uses only the fresh edge
        # CA sent through the pinned SSH connection, not this certificate.
        sp.run(['openssl','req','-new','-x509','-newkey','ed25519','-nodes','-days','1','-subj','/CN=disposable.invalid',
                '-keyout',os.devnull,'-out','peer.pem'],check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        issued=time.monotonic(),time.time()
        diagnostic.seed(peer_ca=Path('peer.pem'),sibling=True,sibling_mfa=mfa,sibling_app='matrix' if device_cut else PRIVATE_NATIVE if combined else native,
                        sibling_inspect=inspect,real_search=real_search,private_cycle=combined,upstream=integrated_real_search)
        recovery=None
        if restoring:
            from site_recovery_test_support import provision_recovery,recovery_store,site_disk_uuid
            store=recovery_store(matrix_restore,scratch)
            recovery=store,provision_recovery(store,work,site_disk_uuid(work/'work.raw'))
        shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd','vars.fd')
        payload=work/'grants.tar'
        files=['known','caowner','capeer','excluded','excluded-cert.pub']
        files+=['disposable-ca','pins.json'] if mfa else ['caowner-cert.pub','capeer-cert.pub']
        if cycle or combined:
            shutil.copyfile('pins.json','cycle-pins.json')
            for name in ('caowner','capeer'):
                files.remove(name)
                Path(name).unlink()
            if combined:
                Path('private-once').write_bytes(sibling_authority(native))
                files.append('private-once')
            else:
                Path('cycle-once').write_bytes(b'workplace.issuer-cycle:two-boots-once\n')
                files.append('cycle-once')
        public={}
        if installed_inspect:public=commission(INSPECTION[0],work)
        if combined:public=commission(native,work)
        elif native:
            files=['known','caowner','caowner-cert.pub']
            if native in ('planka','stalwart',SEARCH):files+=['capeer','capeer-cert.pub']
            if private_native:files=['known','caowner','capeer','disposable-ca','pins.json']
            public=commission(native,work)
        sp.run(['tar','-cf',payload,*files,*(['read-pin.json'] if inspect else [])],check=True)
        for name in files: Path(name).unlink()
        site=services_work/'site.raw'
        with site.open('xb') as f: f.truncate((128 if combined or private_native or installed_inspect else 32)<<30)
        sp.run(['/usr/sbin/mke2fs','-q','-t','ext4','-L','P0SITE','-E','root_owner=0:0,root_perms=0700',site],check=True)
        service_root=services_work/'services'
        service_root.mkdir(mode=0o700)
        for phase in (('install','restart') if lifecycle or revoke or inspect or agent else ('install',)):
            operation=phase if lifecycle else 'mfa' if mfa else 'disposable'
            if revoke: operation='withdraw' if phase=='install' else 'revoked'
            if agent: operation='agent' if phase=='install' else 'cleared'
            if native: operation=native
            if cycle: operation='cycle'
            if inspect:
                operation='commission' if phase=='install' else 'inspect'
                if installed_inspect:operation=INSPECTION[int(phase=='restart')]
                if phase=='restart':
                    payload.unlink()
                    provision_read(payload,installed=installed_inspect)
                    if installed_inspect:public={'p0-ca-sibling':sibling_authority(operation)}
            left,right=socket.socketpair()
            with left,right:
                def services_boot(observe=project):
                    with contextlib.ExitStack() as stack:
                        elastic=None
                        if combined or private_native or installed_inspect or real_search:
                            from elastic_memory import Controller,guest_args
                            host,guest=map(stack.enter_context,socket.socketpair())
                            memory=Controller(8,service_root/(phase+'.mem'),service_root/('peer-'+phase+'.sock'),host,lambda:None)
                            elastic=memory,guest,guest_args
                        port=None
                        if upstream:
                            host_end,port=map(stack.enter_context,socket.socketpair())
                            counters=Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/dev/shm',prefix='p0-pw-')))
                            stack.enter_context(connect(host_end,counters))
                        edit,projector=editor.connect(stack,observe) if editor else (None,observe)
                        invoke(elastic,projector,port,edit)
                        if upstream:
                            from search_link import SEARCH as engines
                            totals=json.loads((counters/'search-counts.json').read_bytes())
                            need(set(totals)==engines and all(type(n) is int and n>=0 for n in totals.values())
                                 and sum(totals.values())>0,'no independent upstream response')
                def invoke(elastic,observe,port,edit):
                    budget=12600 if combined else 7200 if private_native else 4200 if restoring else 3300 if matrix_reboot or installed_inspect else 2300 if native else 1250
                    value=boot(service_root,services,site,'peer-'+phase,FINISHED if editor else 'P0-SIBLING ','services',
                               observer=HERE/'tests/sibling-observer.sh',os_phase=phase,
                               observer_args=(digest(payload),operation,*(('edit',) if editor else ())),edit_port=edit,
                               independent=True,observer_uart=True,serial_project=observe,
                               check_payload=payload,hold_prepare=not public,sibling=left,search_port=port,memory_mib=None if elastic else 8192,
                               elastic=elastic,cpus=6 if elastic else 4,
                               import_credentials=tuple(public),public_credentials=public,
                               observer_seconds=budget,boot_seconds=budget+70,shutdown_seconds=300 if elastic else 100)
                    need(value==(FINISHED if editor else 'P0-SIBLING passed'),'sibling session incomplete')
                if combined:private_boots(workplace,right,services_boot,upstream=integrated_real_search)
                elif device_cut or cycle: returning_device(workplace,right,services_boot,issued=cycle,recovery=recovery)
                else:
                    diagnostic.boot(workplace,phase,peer=right,sibling=services_boot,revoke=operation=='withdraw',sibling_app=native,
                                    inspection=operation in ('inspect',INSPECTION[1]),agent=operation=='agent',real_search=real_search)
                if revoke:
                    # Both certificates were issued for 30 minutes. Expiry is not suspension.
                    need(0<=time.monotonic()-issued[0]<1500 and 0<=time.time()-issued[1]<1500,
                         'inconclusive revocation window')
            sp.run(['/usr/sbin/e2fsck','-fn',site],check=True,stdout=sp.DEVNULL)
    check()
    if editor:return
    label=native if combined else 'native '+native if native else 'lifecycle' if lifecycle else 'revocation' if revoke else 'MFA' if mfa else 'transport'
    print('P0-SIBLING', 'issuer-cycle' if cycle else 'installed-inspection' if installed_inspect else 'agent' if agent else 'inspection' if inspect else label, 'verified')


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ('services','workplace','scratch'): parser.add_argument(arg,type=Path)
    for arg in ('--service-pin','--workplace-pin'): parser.add_argument(arg,required=True)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--lifecycle',action='store_true',help='verify interactive lane across restart and developer image replacement')
    mode.add_argument('--mfa',action='store_true',help='disposable Keycloak MFA and short-lived member certificates')
    mode.add_argument('--revoke',action='store_true',help='suspend a disposable owner during an active SSH session and verify denial after reboot')
    mode.add_argument('--agent',action='store_true',help='isolated synthetic model leases, no prompts or inference')
    mode.add_argument('--tasks',dest='native',action='store_const',const='donetick',help='alias for --native donetick')
    mode.add_argument('--native',choices=sorted(SIBLING_POLICIES),help='one native application on its fresh, pinned disposable fixture')
    mode.add_argument('--private-cycle',action='store_true',help='14 local applications and five lifecycle groups on one pair, two Workplace restarts')
    mode.add_argument('--private-native',action='store_true',help='14 local applications on one mixed installation, no upstream or lifecycle credit')
    mode.add_argument('--matrix-reboot',action='store_true',help='verify the retained device after a sibling reboot and lane replacement')
    parser.add_argument('--workplace-ssd',type=Path,metavar='DIRECTORY',
                        help='Matrix restore only: independent SSD for Workplace, archive and restored P0WORK')
    mode.add_argument('--matrix-restore',type=Path,metavar='PRIVATE_STORE',help='restore encrypted P0WORK onto a fresh Workplace OS and verify retained-device decryption')
    mode.add_argument('--cycle',action='store_true',help='one disposable issuer for MFA, lease, isolation, reboot, replacement and withdrawal')
    mode.add_argument('--installed-inspect',action='store_true',help='enroll an inspection lane and require the installed service after both VMs reboot')
    parser.add_argument('--disruptive',action='store_true',help='authorize the selected private group, issuer cycle, lane setup or device cut on this disposable pair only')
    mode.add_argument('--inspect',action='store_true',help='verify the read-only command with a fresh certificate after reboot')
    mode.add_argument('--real-search',action='store_true',help='authorize the isolated upstream SearXNG sibling rehearsal')
    mode.add_argument('--integrated-real-search',action='store_true',help='authorize the 20-case issued cycle including outbound search')
    parser.add_argument('--develop',metavar='NAME=SHA256',help='diagnostic only: one pinned native client procedure')
    parser.add_argument('--isolated-search',type=int,help=argparse.SUPPRESS)
    args=parser.parse_args()
    if (args.real_search or args.integrated_real_search) and args.isolated_search is None:
        from search_isolation import launch
        need(args.disruptive and not os.environ.get('SSLKEYLOGFILE'),'separate real-search authorization required')
        launch([str(Path(__file__).resolve()),*sys.argv[1:]],issued_cycle=args.integrated_real_search)
    else:exercise(**vars(args))

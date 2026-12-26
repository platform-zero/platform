"""Services fresh execution: prove transport and dispatch independently of app credit."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fresh
from assurance import functional, read, ROOT


def rows(mode='sso'):
    refs = read(ROOT/'release/p0-canonical-full.json')['fragments']
    graph = read(ROOT/'graph/resources/fragments/guest-auth-catalog.json')
    auth = dict(mode=mode,fragments=refs,journeys={r:'application_sso' for r in refs if mode in graph[r]})
    return [row for row in functional(auth,False) if 'auth' in row]


class FreshTests(unittest.TestCase):
    def test_campaign_failure_discard_never_requires_replay_or_releases_an_unreviewed_hold(self):
        import os
        with patch.object(sys, 'path', [str(ROOT/'image'), *sys.path]):
            import assurance_retention as r
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            pools = {name: base/name for name in ('archive','ssd','workplace_ssd','store','work_store')}
            for p in pools.values():
                p.mkdir(mode=0o700)
            lock = base/'lock'
            r.private_file(lock, b'')
            archive = pools['archive']
            work = archive/'run'/'clients'
            site = pools['ssd']/'ca43-abcdefgh'/'site.raw'
            system = work/r.OS
            for p in (work.parent, work, site.parent, system.parent):
                p.mkdir(mode=0o700)
            for p in (site, system):
                r.private_file(p, b'test')
            nonce, uid = 'a'*64, 'a'*36
            paths = dict(pools, output=work.parent, lock=lock, services=base/'template')
            contract = dict(acceptance=False, mode='coordinated-development', paths={k:str(v) for k,v in paths.items()},
                            volumes={str(p):list(r.file_identity(p)[:2]) for p in [*pools.values(),lock]})
            data = r.record(dict(nonce=nonce,contract=contract))
            r.private_file(work.parent/'contract.json',data)
            intent = dict(nonce=nonce,lane='clients',contract=r.sha(data))
            def save(name, obj):
                r.private_file(work/name,r.record(obj))
            save('intent.json',intent)
            save('site.json',dict(path=str(site),uuid=uid))
            save('coordinated.intent',dict(phase='coordinated',nonce=nonce,site=uid,
                                           identities=[r.owned(p)[:2] for p in (site,system)]))
            save('coordinated.command.json',['-nic','none','test:p0-ca-disposable=<omitted>',
                                              'os,file='+str(system),'site,file='+str(site)])
            serial = work/'coordinated.serial.log'
            r.private_file(serial,b'COORD END done\n')
            info = r.record({'backing-filename':str(paths['services']),'format-specific':{'data':{}}})
            cli = ['retention',str(archive),'--lock',str(lock),'--failure',str(work)]
            def apply(pin,*flags):
                with patch.object(sys,'argv',cli+['--prune',pin,*flags]), \
                        patch.object(r,'LOCK',lock), patch.object(r,'approved'):
                    r.main()
            previous = os.umask(0o077)
            self.addCleanup(os.umask, previous)
            with patch.object(r,'site_disk_uuid',return_value=uid), patch.object(r,'custody',return_value=uid), \
                    patch.object(r,'checked',return_value=info), patch.object(r,'settled',side_effect=AssertionError):
                def plan():
                    return r.failure_plan(archive,lock,work)
                with self.assertRaisesRegex(RuntimeError,'contradictory client'):
                    plan()
                serial.write_bytes(b'incomplete\n')
                with self.assertRaisesRegex(RuntimeError,'missing'):
                    plan()
                save('timeout.json',intent)
                self.assertEqual(plan()['terminal'],'timeout')
                (work/'timeout.json').unlink()
                serial.write_bytes(b'COORD END startup\n')
                with self.assertRaisesRegex(RuntimeError,'not a disposable failure lane'):
                    r.failure_plan(archive,lock,work.parent/'recovery')
                with patch.object(r,'custody',return_value='other'), self.assertRaisesRegex(RuntimeError,'wrong synthetic'):
                    plan()
                launch = work/'coordinated.command.json'
                original = launch.read_bytes()
                launch.write_bytes(original.replace(b'"none"',b'"user"'))
                with self.assertRaisesRegex(RuntimeError,'isolation'):
                    plan()
                launch.write_bytes(original)
                before = r.sha(r.record(plan()))
                with self.assertRaisesRegex(RuntimeError,'incomplete diagnostic'):
                    r.diagnostic_hold(work,('why',' ','inspect'))
                r.diagnostic_hold(work,('why','no counters','inspect database'))
                hold = json.loads(r.private_read(work/'hold'))
                self.assertEqual(hold['reviewBy']-hold['created'],72*3600)
                row = plan()
                pin = r.sha(r.record(row))
                release = ['--release-hold',row['hold']]
                for digest, flags in [(before,['--confirm-isolated',*release]),(pin,release),(pin,['--confirm-isolated'])]:
                    with self.assertRaisesRegex(RuntimeError,'review isolation'):
                        apply(digest,*flags)
                with site.open('rb'),self.assertRaises(OSError):
                    apply(pin,'--confirm-isolated',*release)
                self.assertTrue(system.exists() and (work/'hold').exists())
                apply(pin,'--confirm-isolated',*release)
                self.assertFalse(site.exists() or system.exists() or (work/'hold').exists())
                self.assertIsNone(r.hold_pin(work))
                self.assertEqual(r.sha(r.private_read(work/'hold.released')),row['hold'])
                self.assertEqual(json.loads(r.private_read(work/'discarded.json')),row)
                self.assertTrue(serial.exists())
                with self.assertRaisesRegex(RuntimeError,'completed disposition'):
                    plan()

    def test_campaign_owner_precedes_boot_and_leaves_scheduled_ticks_real(self):
        import base64,fcntl,os
        with patch.object(sys,'path',[str(ROOT/'image'),*sys.path]):
            import ovmf_test as vm
        observer=ROOT/'image/tests/assurance-observer.sh'
        def drops(args,journey=b'integrated',script=observer):
            options=vm.diagnostics('services',script,independent=True,observer_args=args,
                                   public_credentials={'p0-ca-journey':journey})
            return {row.split(':',1)[1].split('=',1)[0]:base64.b64decode(row.split(':',1)[1].split('=',1)[1])
                    for row in options if row.startswith('type=11,value=')}
        timer='systemd.unit-dropin.p0-ca.timer'
        for args in [('journey',),('journey','pair','a'*64),('journey','stage-timer'),
                     ('initial','opensearch'),('cold-providers','returning')]:
            self.assertEqual(drops(args)[timer],b'[Unit]\nConditionPathExists=!/\n')
        for args in [('journey','scheduled'),('journey','hourly'),('browser',),()]:
            self.assertNotIn(timer,drops(args,b'returning-services'))
        self.assertNotIn(timer,drops(('journey',),b'returning-assignment'))
        edge=drops(('edge-reload',),script=ROOT/'image/tests/assurance-edge.sh')
        self.assertIn(b'Conflicts=p0-appliance.service',edge['systemd.unit-dropin.multi-user.target'])
        self.assertNotIn('systemd.unit-dropin.p0-ca.service',edge)
        # Exercise the actual guard, including the race where the timer is
        # already inactive but a service start is still queued.
        guard='check_owner() {'+observer.read_text().split('check_owner() {',1)[1].split('\n}',1)[0]+'\n}'
        with tempfile.TemporaryDirectory() as tmp:
            guard=guard.replace('/run/p0-ca.json',tmp+'/report')
            script='''set -eu
systemctl() {
    case "$*" in
      'show -P LoadState p0-ca.timer'|'show -P LoadState p0-ca.service') echo loaded;;
      'show -P ActiveState p0-ca.timer') echo inactive;;
      'show -P ActiveState p0-ca.service') echo "$state";;
      list-jobs*) [[ $queued != error ]] || return 1; printf '%s' "$queued";;
      *) return 1;;
    esac
}
'''+guard+'\ncheck_owner\n'
            for state,jobs,accepted in [('inactive','',True),('active','',False),('inactive','queued',False),('inactive','error',False)]:
                self.assertEqual(subprocess.run(['bash','-c',script],env=dict(state=state,queued=jobs)).returncode==0,accepted)
            path=Path(tmp)/'assessment.lock'
            report=Path(tmp)/'report';report.write_bytes(b'original')
            self.assertNotEqual(subprocess.run(['bash','-c',script],env=dict(state='inactive',queued='')).returncode,0)
            original=os.open
            with path.open('xb') as owner,patch.object(fresh,'run') as run,patch.object(sys,'argv',['fresh','integrated']), \
                 patch.object(fresh.os,'open',side_effect=lambda _,flags,mode:original(path,flags,mode)),patch.object(fresh.os,'umask'):
                fcntl.flock(owner,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):fresh.main()
                run.assert_not_called()
                self.assertEqual(report.read_bytes(),b'original')

    def test_campaign_bound_providers_and_cold_authority(self):
        import fcntl,os
        from pair import pair_binding,required_cases,SERVICES_CPUS,COMMISSION_SECONDS
        with patch.object(sys,'path',[str(ROOT/'image'),*sys.path]):
            import assurance_campaign as campaign
        binding=pair_binding(required_cases(True),False,'a'*64,'b'*64)
        self.assertEqual((binding['vcpus'],binding['commissioningSeconds'],binding['siteStorage']),(10,8100,'nonrotational'))
        self.assertEqual((SERVICES_CPUS,COMMISSION_SECONDS),(10,8100))
        self.assertIn('limit=8100',(ROOT/'image/tests/assurance-observer.sh').read_text())
        self.assertIn('TimeoutStartSec=60min',(ROOT/'image/guest/p0-site-prepare.service').read_text())
        self.assertIn("'TimeoutStartSec=65min'",(ROOT/'image/guest_layout.py').read_text())
        nonce='1'*64
        prefix='[ 1.50] p0-cold-observer[9]: '
        module=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))
        initial=dict.fromkeys(['site','oracle',*campaign.DATABASES],'a'*64)|{'boot':'b'*64}
        second=dict(initial,boot='c'*64)
        campaign.restored(initial,second)
        for field in initial:
            changed=dict(second);changed[field]=initial[field] if field=='boot' else 'd'*64
            with self.assertRaises(RuntimeError):campaign.restored(initial,changed)
        wire=campaign.Observation('initial',nonce,module['project'])
        self.assertIsNone(wire(prefix+'arbitrary console text'))
        with self.assertRaises(RuntimeError):wire(prefix+'P0_COORD start '+nonce+' initial')
        wire(prefix+'P0_COORD reserved '+nonce+' initial')
        wire(prefix+'P0_COORD start '+nonce+' initial')
        wire(prefix+'P0_COORD site '+'a'*64)
        for bad in ['P0_COORD site '+'a'*64,'P0_COORD done '+'2'*64+' initial','BAOCUT oracle raw']:
            with self.assertRaises(RuntimeError):wire(prefix+bad)
        with self.assertRaises(RuntimeError):wire.check(wire(prefix+'P0_COORD done '+nonce+' initial'))
        with self.assertRaises(RuntimeError):wire(prefix+'P0_COORD done '+nonce+' initial')
        for phase in ('initial','returning','edge','coordinated'):
            for startup in (True,False):
                wire=campaign.Observation(phase,nonce,module['project'])
                emit=lambda value:wire(prefix+value)
                emit(f'P0_COORD reserved {nonce} {phase}')
                if startup:
                    self.assertFalse(wire.check(emit('P0_CA_BOOT failed p0v3-vm-caddy.service')))
                    continue
                emit(f'P0_COORD start {nonce} {phase}')
                if phase in ('initial','returning'):
                    for key in ('site','boot',*campaign.DATABASES,'oracle'):
                        emit(('BAOCUT ' if key=='oracle' else 'P0_COORD ')+key+' '+initial[key])
                elif phase=='edge':
                    emit('P0_COORD authorized');emit('CA controlled observation provider.caddy reload')
                else:
                    with patch('builtins.print'):
                        for event in campaign.services_events():emit(event)
                    emit('P0_CA_RESULT complete')
                    for key in campaign.PROVIDERS:emit('P0_COORD '+key)
                self.assertTrue(wire.check(emit(f'P0_COORD done {nonce} {phase}')))
        wire=campaign.Observation('coordinated',nonce,module['project'])
        emit(f'P0_COORD reserved {nonce} coordinated');emit(f'P0_COORD start {nonce} coordinated')
        with patch('builtins.print'):
            events=list(campaign.services_events());idx=events.index('P0_CA_CASE element.phone-reply passed')
            events[idx-1:idx+1]=['P0_CA_CASE element.phone-reply failed']
            for event in events:emit(event)
        failed=emit(f'P0_COORD failed {nonce} coordinated')
        self.assertFalse(wire.check(failed))
        wire.events.pop()
        with self.assertRaises(RuntimeError):wire.check(failed)
        with campaign.volatile_disk() as fd:
            self.assertEqual(os.pread(fd,campaign.SIZE,0),bytes(campaign.SIZE))
            fcntl.fcntl(fd,fcntl.F_ADD_SEALS,campaign.FROZEN)
            with self.assertRaises(OSError):os.pwrite(fd,b'x',0)
            public={'p0-regression':nonce.encode(),'p0-ca-disruptive':b'provider.openbao:synthetic:returning',
                    'p0-ca-db-cut':':'.join(('returning',*campaign.DATABASES)).encode(),
                    'p0-ca-bao-observer':(campaign.TESTS/'assurance-bao-coordinated.py').read_bytes()}
            args=('cold-providers','returning',nonce,'b'*64,'c'*64)
            call=lambda data:campaign.devices(campaign.TESTS/'assurance-observer.sh',args,data,fd,None)
            self.assertIn('readonly=on',call(public)[0][1])
            for bad in [public|{'p0-ca-disposable':b'fresh-v1'},public|{'p0-ca-db-cut':b'initial'},
                        public|{'p0-ca-bao-observer':b'other'}]:
                with self.assertRaises(RuntimeError):call(bad)
        with self.assertRaises(OSError):os.fstat(fd)

    def test_campaign_continues_only_after_verified_shutdown(self):
        from types import SimpleNamespace
        with patch.object(sys,'path',[str(ROOT/'image'),*sys.path]):
            import assurance_campaign as campaign
        for fault in ('functional','missing','foreign','contract','intent','none'):
            with self.subTest(fault),tempfile.TemporaryDirectory() as tmp,patch.object(campaign.storage,'admit'):
                out=Path(tmp)/'evidence';calls=[]
                contract={'acceptance':False,'mode':'coordinated-development',
                          'storage':{'rotation':'sealed-iterations-v1','diagnosticsKeep':3},
                          'paths':{'archive':tmp,'output':str(out)},'lanes':{'clients':list(range(36)),'recovery':list(range(36,40)),'sibling':[40,41],'edge':[42]}}
                job=SimpleNamespace(args=SimpleNamespace(archive=Path(tmp)),contract=contract,groups=contract['lanes'],nonce='a'*64,check=lambda:None,evidence={},
                                    retain=lambda *args:None)
                def lane(work):
                    calls.append(work.name)
                    first=work.name=='clients'
                    if first and fault=='contract':(out/'contract.json').write_bytes(b'changed')
                    if first and fault=='intent':(work/'intent.json').write_bytes(b'{}')
                    if first and fault=='missing':return False
                    names={'clients':['coordinated'],'recovery':['initial','returning'],'sibling':['peer'],'edge':['edge']}
                    for phase in names[work.name]:
                        campaign.save(work/(phase+'.shutdown'),dict(nonce='b'*64 if first and fault=='foreign' else job.nonce,
                                      phase=phase,terminal='failed' if first and fault=='functional' else 'done'))
                    return not (first and fault=='functional')
                for name in campaign.ORDER:setattr(job,name,lane)
                pin=campaign.sha(campaign.record(contract))
                if fault in ('none','functional'):
                    self.assertEqual(campaign.supervise(job,out,pin),fault=='none')
                    self.assertEqual(calls,list(campaign.ORDER))
                    self.assertEqual((out/'report.json').exists(),fault=='none')
                    self.assertEqual((out/'partial.json').exists(),fault=='functional')
                    with self.assertRaises(FileExistsError):campaign.supervise(job,out,pin)
                else:
                    with self.assertRaises((RuntimeError,FileNotFoundError)):campaign.supervise(job,out,pin)
                    self.assertEqual(calls,['clients'])
                    self.assertFalse((out/'report.json').exists())

    def test_campaign_peer_discard_requires_unambiguous_failure(self):
        with patch.object(sys, 'path', [str(ROOT/'image'), *sys.path]):
            import assurance_retention as r
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            serial = work/'peer.serial.log'
            nonce = 'b'*64
            start = f'P0_COORD start {nonce} sibling\n'.encode()
            failure = b'P0-SIBLING failed write\n'
            r.private_file(serial,start+failure)
            self.assertEqual(r.failure_evidence(work,'peer',nonce),'failed')
            for invalid in (start, failure, start+failure+b'P0-SIBLING passed\n', start+b'COORD END done\n'):
                serial.write_bytes(invalid)
                with self.assertRaises(RuntimeError):
                    r.failure_evidence(work,'peer',nonce)
            serial.write_bytes(start+failure)
            r.private_file(work/'peer.shutdown',r.record(dict(phase='peer',nonce=nonce,terminal='done')))
            with self.assertRaisesRegex(RuntimeError,'contradictory shutdown'):
                r.failure_evidence(work,'peer',nonce)

    def test_campaign_retention_is_role_specific_and_holds_uncertainty(self):
        import os
        from types import SimpleNamespace
        with patch.object(sys,'path',[str(ROOT/'image'),*sys.path]):
            import assurance_retention as retention
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            args=SimpleNamespace(archive=root,ssd=root,services=root/'base',domain=root/'domain')
            runs=[]
            for i in range(7):
                work=root/str(i)/('clients' if i!=3 else 'edge');work.mkdir(mode=0o700,parents=True)
                work.parent.chmod(0o700);work.chmod(0o700)
                runs.append(work)
                ok=i!=4
                raw=work/'client.raw' if ok and i!=3 else work.parent/'site.raw'
                system=work/retention.OS;system.parent.mkdir(mode=0o700)
                for p in (raw,system):retention.private_file(p,b'fixture')
                disk=lambda p:dict(identity=retention.owned(p),sha256=retention.digest(p))
                nonce=f'{i:064x}'
                def save(name,data):retention.private_file(work/name,retention.record(data))
                save('intent.json',dict(nonce=nonce))
                save('site.json',dict(path=str(raw)))
                phase='edge' if i==3 else 'coordinated'
                save(phase+'.shutdown',dict(nonce=nonce,phase=phase,terminal='done' if ok else 'failed',
                                           disks=dict(os=disk(system),site=disk(raw))))
                if ok and i!=3:save('relocation.json',dict(source=disk(raw),target=disk(raw)))
                retention.register(args,work,ok,{work/'intent.json':retention.digest(work/'intent.json')},
                                   {raw:disk(raw),system:disk(system)})
            def candidates():return [Path(row['work']) for row in retention.eligible(list(retention.enrolled(root)))]
            self.assertEqual(candidates(),[runs[4],runs[1],runs[0]])
            (runs[6]/'hold').touch();(runs[4]/'retirement.pending').touch()
            self.assertEqual(candidates(),[runs[0]])
            old=runs[0]/'client.raw'
            with old.open('rb'),self.assertRaises(OSError):retention.retire(next(retention.enrolled(root)))
            self.assertTrue(old.exists());self.assertFalse((runs[0]/'retirement.pending').exists())
            reference=os.fsencode(old);dependent=root/'other.qcow2'
            dependent.write_bytes(b'QFI\xfb'+(3).to_bytes(4)+(20).to_bytes(8)+len(reference).to_bytes(4)+reference)
            with self.assertRaisesRegex(RuntimeError,'backing dependency'):retention.dependencies([root],{old})
            (runs[2]/'intent.json').write_bytes(b'changed')
            with self.assertRaisesRegex(RuntimeError,'enrollment proof'):candidates()
            (runs[2]/'hold').touch();old.write_bytes(b'changed')
            with self.assertRaisesRegex(RuntimeError,'changed generation'):candidates()
            def listing(*args):
                names={b'.',b'..',b'ca-claims',b'initializers',b'site-id',b'commission.policy',b'a.started',b'a.completed'}
                if args[-2].endswith('/ca-claims'):names.add(suffix)
                return b''.join(b'/1/0/0/0/'+name+b'/1/\n' for name in names)+b'\n'  # debugfs blank terminator
            with patch.object(retention,'checked',side_effect=listing):
                for suffix in (b'x.pending',b'x.reads.pending',b'x.enrolling',b'x.inflight',b'x.artifacts.pending'):
                    self.assertFalse(retention.settled(old))
                suffix=b'x.actors';self.assertTrue(retention.settled(old))
            with patch.object(retention,'checked',return_value=b''),self.assertRaises(RuntimeError):
                retention.settled(old)

    def test_rwfs_profile_does_not_grant_authority_or_change_series(self):
        run=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['run']
        for options in (dict(pair=object(),journey='integrated'),dict(journey='provider.opensearch'),
                        dict(journey='rehearsal.openbao'),dict(journey='integrated',mode='direct')):
            with self.assertRaisesRegex(RuntimeError,'RWFS'):
                run(None,None,None,rwfs_profile=True,**options)
        exercise=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))['exercise']
        with self.assertRaisesRegex(RuntimeError,'Matrix restore'):
            exercise(None,None,None,None,None,workplace_ssd=ROOT)
        with self.assertRaisesRegex(RuntimeError,'disruptive'):
            exercise(None,None,None,None,None,workplace_ssd=ROOT,matrix_restore=ROOT)

    def test_rwfs_workplace_scratch_is_independent_and_private(self):
        import shutil
        from types import SimpleNamespace
        spaces=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))['sibling_workspaces']
        import site_recovery_test_support as recovery
        cwd=Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            services,ssd,store,block=(Path(tmp)/name for name in ('services','ssd','store','block'))
            for directory in services,ssd,store,block:directory.mkdir(mode=0o700)
            (block/'queue').mkdir()
            flag=block/'queue/rotational'
            capacity=SimpleNamespace(free=110<<30)
            with patch.object(recovery,'_block_device',side_effect=lambda p:block if p==ssd else services), \
                 patch.object(shutil,'disk_usage',return_value=capacity):
                flag.write_text('1')
                with self.assertRaisesRegex(RuntimeError,'nonrotational'):
                    with spaces(services,ssd,store):self.fail()
                flag.write_text('0')
                with self.assertRaisesRegex(RuntimeError,'independent'):
                    with spaces(ssd,ssd,store):self.fail()
                with self.assertRaisesRegex(RuntimeError,'separate'):
                    with spaces(services,ssd,ssd):self.fail()
                with spaces(services,ssd,store) as (left,right):
                    self.assertEqual((left.parent,right.parent,Path.cwd()),(services,ssd,right))
                    for directory in left,right:self.assertEqual(directory.stat().st_mode & 0o777,0o700)
                self.assertEqual(Path.cwd(),cwd)
                self.assertFalse(left.exists() or right.exists())
                capacity.free-=1
                with self.assertRaisesRegex(RuntimeError,'110 GiB'):
                    with spaces(services,ssd,store):self.fail()
                with spaces(services,None,None) as (left,right):self.assertEqual(left,right)

    def test_openbao_init_response_wait_is_one_shot(self):
        from unittest.mock import Mock,call
        request=runpy.run_path(str(ROOT/'image/tests/assurance-bao.py'))['request']
        for method,path in [('PUT','sys/init'),('GET','sys/init'),('PUT','sys/unseal')]:
            connection=Mock()
            client=connection.return_value
            client.getresponse.side_effect=TimeoutError
            with patch.dict(request.__globals__,target=lambda:(None,'127.0.0.1')), \
                 patch('ssl.create_default_context') as context,patch('socket.create_connection'), \
                 patch('http.client.HTTPSConnection',connection):
                sock=context.return_value.wrap_socket.return_value
                with self.assertRaises(TimeoutError):request(method,path,None)
                self.assertEqual(connection.call_count,1)
                self.assertEqual(connection.call_args.kwargs['timeout'],12)
                self.assertEqual(client.request.call_count,1)
                client.getresponse.assert_called_once_with()
                client.close.assert_called_once_with()
                self.assertEqual(sock.settimeout.call_args_list,[call(90)] if (method,path)==('PUT','sys/init') else [])

    def test_returning_matrix_restore_is_not_first_boot_authority(self):
        import sibling_native
        from workplace_plan import RW_MATRIX,MATRIX_REBOOT,MATRIX_RESTORE,sibling_site
        # In-memory wire vector only. The offline test must neither read the
        # operator's saved notice decision nor commission a site.
        policy=(b'P0-COMMISSION-FULLSSO13\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
                b'qbittorrent=accept-notice\nowner-mail=private-delivery\n'
                b'full-stack=private-sso-media-case-actors-local-mail-no-peers-v13\n'
                b'Disposable browser test site.\n')
        authority={'p0-commission-v1':policy,
                   'p0-ca-sibling':b'workplace.matrix:returning-device-restore-once',
                   'p0-ca-disruptive':b'workplace.matrix.returning-device-restore'}
        self.assertTrue(sibling_site(RW_MATRIX,authority))
        for app in ('matrix',MATRIX_REBOOT,MATRIX_RESTORE):
            self.assertFalse(sibling_site(app,authority))
        for key in authority:
            self.assertFalse(sibling_site(RW_MATRIX,authority|{key:authority[key]+b'x'}))
            self.assertFalse(sibling_site(RW_MATRIX,{k:v for k,v in authority.items() if k!=key}))
        for key in ('p0-ca-disposable','p0-ca-search','p0-ca-edit'):
            self.assertFalse(sibling_site(RW_MATRIX,authority|{key:b'fresh-v1'}))

    def test_all_phone_cases_reach_isolated_driver(self):
        from types import SimpleNamespace
        import os
        import shutil
        devices=[r for r in rows() if r['client']=='stock-android']
        self.assertEqual({r['id'] for r in devices},{'element.phone-reply','homeassistant.phone-trigger',
            'jellyfin.phone-play','mastodon.phone-mention','seafile.phone-transfer','livekit.phone-call'})
        with tempfile.TemporaryDirectory() as home,patch.object(fresh,'client_home',return_value=Path(home)), \
             patch.object(fresh.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=99,pw_gid=99)), \
             patch.object(fresh,'client_image',return_value='c'*64), \
             patch.object(fresh,'browser_filter',return_value='--security-opt=seccomp=/test'), \
             patch('grp.getgrnam',return_value=SimpleNamespace(gr_gid=44)), \
             patch.object(shutil,'disk_usage',return_value=SimpleNamespace(free=60<<30)), \
             patch.object(os,'chown'),patch.object(fresh.progress,'run') as run, \
             patch.object(fresh.progress,'channels') as channels,patch.object(tempfile,'TemporaryDirectory') as scratch:
            channels.return_value.__enter__.return_value=(['--env=P0_CA_SUPERVISED=1'],[3,4])
            from android_template import SETUP
            from unittest.mock import MagicMock
            template=MagicMock()
            template.clone.return_value.__enter__.return_value=home+'/avd'
            env={'PW_SITE':home,'HOME':home}
            fresh.launch(['/usr/bin/python3','-IB',SETUP],env=env,timeout=900,provision=Path(home)/'master')
            self.assertIn('--network=none',run.call_args.args[0])
            self.assertNotIn('--dns=none',run.call_args.args[0])
            self.assertIn('--volume='+home+'/empty-resolver:/etc/resolv.conf:ro,nosuid,nodev,noexec',run.call_args.args[0])
            self.assertEqual((Path(home)/'empty-resolver').read_bytes(),b'')
            self.assertIn('--volume='+home+'/master:/run/p0-ca-avd:rw,nosuid,nodev',run.call_args.args[0])
            run.reset_mock()
            for row in devices:
                case,spec=fresh.resolve(row,False)
                with patch.object(fresh,'RUN',Path(home)):
                    script=fresh.scoped_script(spec).read_text()
                    suite='element' if case[0]=='livekit' else spec.suite
                    self.assertIn('guest.sh" '+suite+'; then',script)
                    self.assertIn('FULL-END 0 failed',script)
                cmd=fresh.command(case,spec,Path('/tmp'),fresh.APKS_DIR)
                with self.assertRaises(PermissionError):fresh.launch(cmd,env=env,timeout=100)
                fresh.launch(cmd,env=env,timeout=100,template=template)
                args=run.call_args.args[0]
                self.assertEqual(args[-5:],['--ca-sso',*case,'/run/p0-ca-avd',str(fresh.APKS_DIR)])
                for flag in ['--device=/dev/kvm:/dev/kvm:rw','--group-add=44','--user=99:99',
                             '--network=ns:/run/netns/p0-ca','--env=ANDROID_HOME='+str(fresh.SDK),
                             '--cap-drop=all','--security-opt=no-new-privileges','--read-only',
                             '--volume=/opt/p0-android:/opt/p0-android:ro,nosuid,nodev']:
                    self.assertIn(flag,args)
                self.assertIn('--volume='+home+'/avd:/run/p0-ca-avd:rw,nosuid,nodev',args)
                self.assertFalse(any('/master' in str(a) for a in args))
            self.assertEqual(run.call_count,6)
            phone=fresh.command(('homeassistant','stock-android'),fresh.binding(('homeassistant','stock-android'),'sso',integrated=True),Path('/tmp'),fresh.APKS_DIR)
            paired=dict(env,PW_CASE_ROSTER='home-phone',PW_WEB_PORT='443',PW_JOURNEY_SITE='scoped-arpa',PW_HA_MODE='sso',PW_FULL_FAILURE_STEP='homeassistant')
            with patch('home_case.check_pairing') as permit:
                for bad in (dict(PW_MAIL_PORT='2993'),dict(PW_CASE_ROSTER='home-web'),dict(P0_CA_AUTH='direct')):
                    with self.assertRaises(PermissionError):fresh.launch(phone,env=paired|bad,timeout=1500,template=template,returning=True)
                permit.assert_not_called()
                fresh.launch(phone,env=paired,timeout=1500,template=template,returning=True)
                permit.assert_called_once_with(Path(home),template)
                flags=run.call_args.args[0]
                self.assertIn('--network=ns:/run/netns/p0-ca-read',flags)
                self.assertIn('--env=PW_CA_RETURN_PHONE=homeassistant.phone-trigger',flags)
                self.assertFalse(any('PW_CA_FRESH' in str(f) or 'PW_MAIL_PORT' in str(f) for f in flags))
            import media_case
            playback=('jellyfin','stock-android')
            media_cmd=fresh.command(playback,fresh.binding(playback,'sso',integrated=True),Path('/tmp'),fresh.APKS_DIR)
            actor=dict(env,PW_CASE_ROSTER='media-phone',PW_WEB_PORT='443',PW_JOURNEY_SITE='scoped-arpa',PW_JELLYFIN_MODE='sso',PW_FULL_FAILURE_STEP='jellyfin')
            with patch('home_case.check_phone_grant') as permit:
                for bad in (paired,actor|dict(PW_CASE_ROSTER='media-web'),actor|dict(PW_MAIL_PORT='2993')):
                    with self.assertRaises(PermissionError):fresh.launch(media_cmd,env=bad,timeout=1500,template=template,returning=True)
                permit.assert_not_called()
                fresh.launch(media_cmd,env=actor,timeout=1500,template=template,returning=True)
                permit.assert_called_once_with(Path(home),template,media_case.PHONE,media_case.admit)
                flags=run.call_args.args[0]
                self.assertIn('--env=PW_CA_RETURN_PHONE=jellyfin.phone-play',flags)
                self.assertFalse(any('PW_CA_FRESH' in str(f) or 'PW_MAIL_PORT' in str(f) for f in flags))
            import android_media as media
            import hashlib
            self.assertEqual(set(media.DRIVERS),{r['id'] for r in devices})
            key=row['id'];raw=media.driver_path(key).read_bytes()
            payload=media.driver_payload(key,hashlib.sha256(raw).hexdigest())
            with self.assertRaises(ValueError):media.driver_payload(key,'0'*64)
            with self.assertRaises(PermissionError):media.stage_driver('integrated',payload,Path(home))
            with self.assertRaises(PermissionError):media.stage_driver(key,payload+b' ',Path(home))
            driver=media.stage_driver(key,payload,Path(home))
            self.assertEqual(driver[0].read_bytes(),raw)
            with patch.object(fresh,'RUN',Path(home)):
                fresh.launch(cmd,env=env,timeout=100,template=template,driver=driver)
                args=run.call_args.args[0]
                self.assertIn(f'--volume={driver[0]}:{driver[1]}:ro,nosuid,nodev,noexec',args)
                self.assertIn('--env=P0_DEV_DRIVER=1',args)
                with self.assertRaises(PermissionError):
                    fresh.launch(cmd,env=env,timeout=100,template=template,driver=(driver[0],media.driver_path(key)))
                with self.assertRaises(PermissionError):
                    fresh.launch(['/usr/bin/python3','-IB',SETUP],env=env,timeout=900,provision=Path(home)/'master',driver=driver)
            launch=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['run']
            for args in [dict(journey='integrated'),dict(journey=key,pair=True),dict(journey=key,reboot=True)]:
                with self.assertRaisesRegex(RuntimeError,'scoped phone development only'):
                    launch(None,None,None,dev_driver='0'*64,android=Path(home),**args)

    def test_android_template_is_stopped_private_and_cloned_before_app_input(self):
        from contextlib import ExitStack
        import android_template as avd
        import os
        from types import SimpleNamespace
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp);ca=home/'edge-ca.pem';ca.write_bytes(b'-----BEGIN CERTIFICATE-----\npublic')
            (home/'account').write_text('not for setup')
            disk='base/.android/avd/p0-template.avd/userdata-qemu.img'
            def provision(cmd,*,env,provision,**kwargs):
                staging=Path(env['PW_SITE'])
                self.assertEqual(list(staging.iterdir()),[staging/ca.name])
                (provision/disk).parent.mkdir(parents=True)
                (provision/disk).write_bytes(b'clean')
                (provision/'ready').write_text(json.dumps(avd.pins(staging)))
            build=Mock(side_effect=provision);new=tempfile.TemporaryDirectory
            with ExitStack() as stack,patch.object(avd.shutil,'disk_usage',return_value=SimpleNamespace(free=60<<30)), \
                    patch.object(avd.tempfile,'TemporaryDirectory',side_effect=lambda **kw:new(dir=home)):
                from contextlib import redirect_stdout
                from io import StringIO
                template=avd.Template(stack)
                session=SimpleNamespace(avd=template)
                output=StringIO()
                with redirect_stdout(output),patch.object(template,'provision',side_effect=lambda *_:template.prepare(home,build)):
                    fresh.Local.provision_phone(session,'homeassistant-sso')
                    fresh.Local.provision_phone(session,'homeassistant-sso')
                self.assertEqual(output.getvalue(),'CA Android template ready\n')
                for _ in range(2):
                    with redirect_stdout(output):template.prepare(home,build)
                    self.assertEqual(output.getvalue(),'CA Android template ready\n')
                    with template.clone(home,os.getuid()) as clone:
                        self.assertEqual((clone/disk).read_bytes(),b'clean')
                        (clone/disk).write_bytes(b'app data')
                    self.assertFalse(clone.exists())
                build.assert_called_once()
                self.assertEqual(template.retired,2)
                with patch.object(avd.os,'fdatasync',side_effect=OSError('writeback')),self.assertRaisesRegex(OSError,'writeback'):
                    with template.clone(home,os.getuid()):self.fail('released unsynced clone')
                self.assertEqual(template.retired,2)
                master=template.master
                self.assertEqual((master/disk).read_bytes(),b'clean')
                cp=avd.sp.run
                def incomplete(cmd,**kwargs):
                    cp(cmd,**kwargs)
                    (cmd[-1]/disk).write_bytes(b'partial')
                with patch.object(avd.sp,'run',side_effect=incomplete),self.assertRaisesRegex(PermissionError,'incomplete or shared'):
                    with template.clone(home,os.getuid()):self.fail('released invalid clone')
                with self.assertRaisesRegex(PermissionError,'incomplete or shared'):
                    avd.check_copy(template.inventory,master,os.getuid())
                with self.assertRaisesRegex(PermissionError,'template changed'):
                    with template.clone(home,os.getuid()) as clone:
                        self.assertFalse((master/disk).samefile(clone/disk))
                        (master/disk).write_bytes(b'dirty')
                self.assertFalse(clone.exists())
                with self.assertRaisesRegex(PermissionError,'template changed'):
                    with template.clone(home,os.getuid()):self.fail('reused a modified master')
                self.assertEqual(template.retired,2)
                (master/'alias').symlink_to(home/'account')
                with self.assertRaises(PermissionError):avd.validate(master,os.getuid(),template.expected)
                ca.write_bytes(b'changed')
                with self.assertRaises(PermissionError):template.prepare(home,build)
            self.assertFalse(master.exists())

    def test_returning_browser_oci_scope_and_local_image(self):
        from types import SimpleNamespace
        home='/dev/shm/p0-test'
        env=dict(HOME=home,PW_SITE=home,SECRET='must-not-pass',HTTP_PROXY='must-not-pass')
        with patch.object(fresh,'client_home',return_value=Path(home)), \
             patch.object(fresh.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=99,pw_gid=99)), \
             patch.object(fresh,'browser_filter',return_value='--security-opt=seccomp=/test'), \
             patch.object(Path,'read_text',return_value='f'*64+'\n'),patch.object(subprocess,'run') as run, \
             patch.object(fresh.progress,'channels') as channels,patch.object(fresh.progress,'run') as monitor:
            channels.return_value.__enter__.return_value=(['--env=P0_CA_SUPERVISED=1','--volume=/run/test:/run/p0-progress:ro,nosuid,nodev,noexec'],[3,4])
            run.side_effect=[SimpleNamespace(returncode=1),None,None]
            fresh.launch(['node','case.cjs'],env=env,timeout=120,returning=True)
            commands=[call.args[0] for call in run.call_args_list]
            self.assertEqual(commands[0],commands[2])
            self.assertEqual(commands[1],['podman','pull','--quiet','oci-archive:/usr/share/p0/ca-client.oci'])
            cmd,pipes=monitor.call_args.args
            self.assertEqual(pipes,[3,4])
            self.assertFalse(any(str(arg).startswith('--timeout') for arg in cmd))
            for arg in ['--rm','--pull=never','--network=ns:/run/netns/p0-ca-read','--user=99:99',
                        '--http-proxy=false','--log-driver=none','--cap-drop=all','--read-only',
                        '--security-opt=no-new-privileges','--security-opt=seccomp=/test','f'*64,'--env=P0_CA_SUPERVISED=1']:
                self.assertIn(arg,cmd)
            self.assertEqual([arg for arg in cmd if str(arg).startswith('--volume=')],
                             [f'--volume={home}:{home}:rw,nosuid,nodev,noexec','--volume=/run/test:/run/p0-progress:ro,nosuid,nodev,noexec'])
            for bad in ['must-not-pass','--privileged','kvm','podman.sock','/var/lib/p0','--network=host']:
                self.assertNotIn(bad,str(cmd))
            with patch.object(Path,'read_text',return_value='localhost/test:latest\n'), self.assertRaises(PermissionError):
                fresh.client_image()

    def test_browser_profile_preserves_other_kernel_filters(self):
        caps=dict(caps=['CAP_SYS_CHROOT'])
        allow=dict(names=['chroot'],action='SCMP_ACT_ALLOW',includes=caps)
        deny=dict(names=['chroot'],action='SCMP_ACT_ERRNO',excludes=caps)
        other=dict(names=['mount','setns'],action='SCMP_ACT_ERRNO')
        policy=dict(defaultAction='SCMP_ACT_ERRNO',syscalls=[allow,other,deny])
        result=fresh.chromium_profile(policy)
        self.assertEqual(result,dict(policy,syscalls=[other,dict(names=['chroot'],action='SCMP_ACT_ALLOW')]))
        for modified in (dict(defaultAction='SCMP_ACT_ALLOW'),dict(syscalls=[allow,other]),
                         dict(syscalls=[allow,other,dict(deny,names=['chroot','mount'])])):
            with self.assertRaises(PermissionError): fresh.chromium_profile(dict(policy,**modified))

    def test_android_media_bound_before_mount_and_released_on_error(self):
        import android_media as media
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            disk=root/'payload'
            disk.write_bytes(bytes(4096))
            pin=hashlib.sha256(disk.read_bytes()).hexdigest().encode()+b'\n'
            check=runpy.run_path(str(ROOT/'image/ovmf_test.py'))['installed_android_media']
            data={'p0-commission-v1':b'policy','p0-ca-journey':b'installed-android-media','p0-ca-android-pin':pin.strip()}
            self.assertFalse(check(disk,data));disk.chmod(0o400)
            self.assertTrue(check(disk,data))
            rehearsal={**data,'p0-ca-journey':b'installed-android-template'}
            self.assertTrue(check(disk,rehearsal))
            for journey in (b'manual-home-phone',b'manual-media-phone'):
                manual={**data,'p0-ca-journey':journey}
                self.assertFalse(check(disk,manual))
                self.assertTrue(check(disk,{**manual,'p0-commission-v1':b'P0-COMMISSION-FULLSSO13\nowner-login=labowner\n'}))
            self.assertFalse(check(disk,{**rehearsal,'p0-ca-disposable':b'fresh-v1'}))
            link=root/'linked';link.symlink_to(disk);self.assertFalse(check(link,data))
            for field,value in [('p0-ca-disposable',b'fresh-v1'),('p0-ca-journey',b'integrated'),('p0-ca-android-pin',b'0'*64),('p0-ca-edit',b'edit')]:
                self.assertFalse(check(disk,{**data,field:value}))
            disk.chmod(0o600)
            with patch.object(Path,'is_block_device',return_value=True),patch.object(subprocess,'check_output') as block:
                block.side_effect=[b'1\n',b'4096\n']
                media.verify(disk,pin)
                for replies,expected in [([b'0\n'],pin),([b'1\n',b'1\n'],pin),([b'1\n',b'4096\n'],b'a'*64+b'\n')]:
                    block.side_effect=replies
                    with self.assertRaises(PermissionError):media.verify(disk,expected)
            mount=root/'root';mount.mkdir()
            with patch.object(media,'ROOT',mount),patch.object(media,'PIN',disk),patch.object(media,'DEVICE',disk), \
                    patch.object(media,'verify') as verify,patch.object(subprocess,'run') as run:
                with self.assertRaises(PermissionError):
                    with media.mounted():self.fail('missing sdk and apks')
                verify.assert_called_once()
                self.assertEqual(run.call_args_list[0].args[0],['mount','-t','squashfs','-o','ro,nodev,nosuid',disk,mount])
                self.assertEqual(run.call_args_list[1].args[0],['umount',mount])
                verify.side_effect=PermissionError
                with self.assertRaises(PermissionError):
                    with media.mounted():self.fail('wrong pin')
                self.assertEqual(run.call_count,2)

    def test_ca_pair_requires_bound_ordered_events_and_clean_teardown(self):
        import hashlib
        import uuid
        runner=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['paired']
        prefix='[ 1.0000] p0-cold-observer[21]: '
        events=[]
        for row in rows():
            key=row['id']
            events.append('P0_CA_CASE '+key+' running')
            if key in fresh.METRICS:
                events.append('P0_CA_CASE '+fresh.GATEWAY+' passed')
            events.append('P0_CA_CASE '+key+' passed')
        self.assertEqual(len(events),66)
        observer=runner.__globals__['PairObservation'](None)
        phones={r['id'] for r in rows() if r['client']=='stock-android'}
        self.assertEqual(len(phones),6)
        with patch('builtins.print'):
            for event in events:
                _,key,state=event.split()
                if key not in phones:observer.filter(prefix+event)
                elif state=='running':observer.filter(prefix+'P0_CA_CASE '+key+' unavailable')
        marker=observer.filter(prefix+'P0_CA_RESULT android-unavailable')
        self.assertIsNone(observer.filter(prefix+'P0_CA_RESULT android-unavailable extra'))
        with self.assertRaisesRegex(RuntimeError,'26 passed, 6 Android unavailable'):observer.diagnostic(marker)
        with self.assertRaisesRegex(RuntimeError,'out-of-order'):observer.diagnostic('P0_CA_RESULT complete')
        with self.assertRaisesRegex(RuntimeError,'out-of-order'):observer.verify(marker)
        observer.events.pop()
        with self.assertRaisesRegex(RuntimeError,'out-of-order'):observer.diagnostic(marker)
        full=[]
        for event in events:
            _,key,state=event.split()
            if key in phones and state=='passed':
                if 'CA Android template ready' not in full:full.append('CA Android template ready')
                full.append('CA Android clone retired')
            full.append(event)
        self.assertEqual(len(full),73)
        for omitted in ('CA Android template ready','CA Android clone retired'):
            # Outside integrated runs these lines must be diagnostic only;
            # the development projector rejects any returned evidence.
            with patch('builtins.print'):self.assertIsNone(runner.__globals__['project'](prefix+omitted))
            observer.events=full.copy();observer.events.remove(omitted)
            with self.assertRaisesRegex(RuntimeError,'out-of-order'):observer.diagnostic('P0_CA_RESULT complete')
            observer.events=full+[omitted]
            with self.assertRaisesRegex(RuntimeError,'out-of-order'):observer.diagnostic('P0_CA_RESULT complete')
        observer.events=full
        observer.diagnostic('P0_CA_RESULT complete')
        def launch(media,pin,scratch,*,journey,pair,android):
            self.assertEqual(journey,'integrated')
            self.assertEqual(pair.android_pin,hashlib.sha256(android.read_bytes()).hexdigest())
            identity=first if failure=='duplicate' or not boots else uuid.uuid4()
            boots.append(identity)
            installed='0'*64 if failure=='runner' else pair.runner
            marker=prefix+f'P0_CA_PAIRED {identity} {installed}'
            if failure=='early':pair.filter(marker)
            for event in full[1:] if failure=='missing' else full:
                pair.filter(prefix+event)
            if failure in foreign:pair.filter(prefix+foreign[failure])
            receipt=pair.filter(marker)
            if failure=='duplicate-result':pair.filter(marker)
            if failure=='replaced':receipt=receipt.replace(str(identity),str(uuid.uuid4()))
            pair.verify(receipt)
            if failure=='shutdown' or failure=='last-stop' and len(boots)==10:raise RuntimeError('unclean shutdown')
        with tempfile.TemporaryDirectory() as tmp,patch.dict(runner.__globals__,run=launch),patch('builtins.print'):
            scratch=Path(tmp)
            image=scratch/'mock.img'
            image.write_bytes(b'test')
            android=scratch/'mock.android'
            android.write_bytes(bytes(4096))
            pin=hashlib.sha256(image.read_bytes()).hexdigest()
            with self.assertRaisesRegex(RuntimeError,'writable Android'):
                runner(image,pin,scratch,None,android=android,expected_plan=None)
            android.chmod(0o400)
            from pair import pair_binding, required_cases
            plan=pair_binding(required_cases(True),False,pin,hashlib.sha256(android.read_bytes()).hexdigest())
            foreign={'development':'P0_CA_DEVELOPMENT finished','diagnostic':'P0_CA_RESULT complete',
                     'scoped':'P0_CA_VERIFIED passed','unknown':'P0_CA_CASE unknown.unregistered passed'}
            for failure in (*foreign,'early','duplicate-result','replaced','missing','runner','shutdown','duplicate','last-stop','none'):
                boots=[]
                first=uuid.uuid4()
                out=scratch/failure
                self.assertEqual(runner(image,pin,scratch,out,android=android,expected_plan=plan['pairPlanSha256']),failure=='none')
                receipt=json.loads((out/'result.json').read_bytes())
                self.assertEqual(receipt['status'],'passed' if failure=='none' else 'incomplete')
                self.assertEqual(len(boots),{'duplicate':2,'none':10,'last-stop':10}.get(failure,1))
                self.assertEqual(receipt['requiredSites'],10)
                if failure=='none':
                    self.assertEqual(len(set(boots)),10)
                    self.assertEqual(sum(len(site['cases']) for site in receipt['sites']),320)
                    self.assertEqual(receipt['executor'],'services')
                    self.assertEqual(receipt['androidSha256'],hashlib.sha256(android.read_bytes()).hexdigest())
                    for site in receipt['sites']:
                        self.assertEqual(site['events'],[*full,f"P0_CA_PAIRED {site['siteId']} {receipt['runnerSha256']}"])

    def test_forgejo_requires_the_original_private_project_and_exact_comment_in_storage(self):
        import forgejo_case as witness
        import sqlite3,uuid
        from contextlib import closing
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp,patch.object(witness,'SITE',Path(tmp)):
            home=Path(tmp);(home/'inputs').mkdir();realm=home/'inputs/identity-realm.json'
            users=[dict(username=role,id=str(uuid.uuid4()),groups=['/developers']) for role in witness.ROLES]
            realm.write_text(json.dumps(dict(users=users)))
            for mode,native in [('sso',True),('sso',False),('direct',False)]:
                with self.subTest(mode=mode,native=native),closing(sqlite3.connect(':memory:')) as db:
                    # Exercise the actual boolean query on synthetic rows, not a
                    # PostgreSQL schema or running-release claim.
                    db.executescript('''ATTACH ':memory:' AS public;
                    CREATE TABLE public.repository(id,owner_id,name,lower_name,is_private);
                    CREATE TABLE public."user"(id,name,login_name,login_source,is_active,is_admin);
                    CREATE TABLE public.login_source(id,name,is_active);
                    CREATE TABLE public.issue(id,repo_id,poster_id,"index",name,is_pull);
                    CREATE TABLE public."comment"(issue_id,poster_id,content,type);
                    CREATE TABLE public.collaboration(repo_id,user_id);
                    INSERT INTO public.login_source VALUES(10,'p0',1);''')
                    def execute(cmd,**kw):
                        self.assertEqual(cmd[-2:],['-d','forgejo'])
                        sql=kw['input'].decode();self.assertTrue(sql.startswith('BEGIN READ ONLY;'))
                        self.assertTrue(sql.endswith('; ROLLBACK;'))
                        result,=db.execute(sql.split('; ')[3]).fetchone()
                        return SimpleNamespace(stdout=b't\n' if result else b'f\n')
                    def mutate():
                        original=witness.prepare(home,mode)
                        identity=original[1];tag=original[2];repo='handover-'+tag
                        self.assertEqual((home/'forgejo-run').read_text(),tag)
                        (home/'forgejo-run').unlink()
                        with self.assertRaises(RuntimeError):witness.verify(original,native=native)
                        for i,name in enumerate(identity,1):db.execute('INSERT INTO public."user" VALUES(?,?,?,10,1,0)',(i,name,name))
                        db.execute('INSERT INTO public.repository VALUES(11,1,?,?,1)',(repo,repo))
                        db.execute('INSERT INTO public.issue VALUES(21,11,1,1,?,0)',('Research '+tag,))
                        db.execute('INSERT INTO public.collaboration VALUES(11,2)')
                        text='Review complete '+tag if native else 'Reviewed the handover '+tag+'.'
                        db.execute('INSERT INTO public."comment" VALUES(21,2,?,0)',(text,))
                        db.commit();witness.verify(original,native=native)
                        with patch.object(witness.secrets,'token_hex',return_value=tag),self.assertRaises(RuntimeError):witness.prepare(home,mode)
                        cases=['UPDATE public.repository SET is_private=0','UPDATE public.repository SET owner_id=3',
                               'UPDATE public.issue SET poster_id=2','UPDATE public.issue SET "index"=2',
                               'UPDATE public."comment" SET poster_id=1','UPDATE public."comment" SET content=content||\'x\'',
                               'INSERT INTO public."comment" SELECT * FROM public."comment"',
                               'DELETE FROM public.collaboration','INSERT INTO public.collaboration VALUES(11,3)',
                               'UPDATE public."user" SET is_admin=1 WHERE id=2']
                        if mode=='sso':cases.append('UPDATE public.login_source SET is_active=0')
                        for sql in cases:
                            db.execute(sql)
                            with self.assertRaises(RuntimeError):witness.verify(original,native=native)
                            db.rollback()
                        with self.assertRaises(PermissionError):witness.verify((mode,tuple(reversed(identity)),tag))
                        with self.assertRaises(PermissionError):witness.verify((mode,identity,"'"+tag))
                    with patch.object(subprocess,'run',side_effect=execute):mutate()
            realm.write_text(json.dumps(dict(users=[*users,users[0]])))
            with self.assertRaises(ValueError):witness.actors('sso')
            session=fresh.Local.__new__(fresh.Local)
            with (patch.object(fresh,'launch'),patch.object(witness,'prepare',return_value='original'),
                  patch.object(witness,'verify',side_effect=RuntimeError('no comment')) as check):
                with self.assertRaisesRegex(RuntimeError,'no comment'):
                    session.execute_client(['node',fresh.JOURNEYS/'forgejo/web.cjs'],env={'PW_SITE':tmp,'PW_FORGEJO_MODE':'sso'})
                check.assert_called_once_with('original')

    def test_issuer_failure_requires_an_exact_private_label_and_never_changes_exit(self):
        project=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['project']
        prefix='[ 1.0000] p0-cold-observer[21]: CA issuer boundary: '
        session=object.__new__(fresh.Local)
        with tempfile.TemporaryDirectory() as tmp:
            marker=Path(tmp)/'issuer-failure'
            for label in ('login timeout','otp clock','enroll duplicate','verify error','login secret','private error','login timeout extra','login timeout\nprivate'):
                marker.write_text(label+'\n')
                ok=label in ('login timeout','otp clock','enroll duplicate','verify error')
                with patch('builtins.print') as out:
                    self.assertIsNone(project(prefix+label))
                    self.assertEqual(out.call_count,int(ok))
                with (patch.object(fresh,'launch',side_effect=subprocess.CalledProcessError(41,['private'])) as launch,
                      patch('builtins.print') as out,self.assertRaises(subprocess.CalledProcessError) as caught):
                    session.execute_client(['node','fixture'],env={'PW_SITE':tmp})
                self.assertEqual(caught.exception.returncode,41);launch.assert_called_once()
                self.assertEqual('CA issuer boundary:' in str(out.call_args_list),ok)
                self.assertNotIn('private',str(out.call_args_list))
            original=marker.rename(Path(tmp)/'other')
            original.write_text('login timeout\n');marker.symlink_to(original)
            self.assertIsNone(fresh.client_label({'PW_SITE':tmp},'issuer-failure'))

    def test_gateway_boundaries_are_diagnostic_only(self):
        key='prometheus.query-window'
        cmd=['node',fresh.JOURNEYS/'prometheus/web.cjs']
        session=object.__new__(fresh.Local);session.gateway_witnesses=set()
        with tempfile.TemporaryDirectory() as tmp:
            for err,marker,expected in [
                    (subprocess.CalledProcessError(233,['private']),'fresh-read','exit fresh-read'),
                    (subprocess.CalledProcessError(-9,['private']),'private','exit unobserved'),
                    (subprocess.TimeoutExpired(['private'],7),'returning-query-table','timeout returning-query-table'),
                    (None,'receipt','invalid-receipt receipt')]:
                (Path(tmp)/'client-phase').write_text(marker+'\n')
                with (patch.object(fresh,'launch',side_effect=err) as launch,
                      patch.object(fresh,'gateway_receipt',side_effect=RuntimeError('private')),
                      patch('builtins.print') as output,self.assertRaises(type(err) if err else RuntimeError)):
                    session.execute_client(cmd,env={'PW_SITE':tmp})
                launch.assert_called_once()
                output.assert_called_with('CA gateway boundary:',*expected.split(),file=sys.stderr,flush=True)
                self.assertNotIn('private',str(output.call_args_list))
                self.assertNotIn(key,session.gateway_witnesses)

    def test_gateway_witness_requires_both_contracts_and_private_receipt(self):
        import os
        from types import SimpleNamespace
        provider = dict(id=fresh.GATEWAY,client='provider',witnesses=['callback','cookie-scope','independent-logout'])
        inventory = [*rows(),provider]
        for key in (*fresh.METRICS,fresh.CORPUS,fresh.GATEWAY):
            consumer,checked = fresh.gateway_cases(inventory,key)
            self.assertEqual(consumer['id'],fresh.METRICS[0] if key==fresh.GATEWAY else key)
            self.assertEqual(checked,provider)
        session = object.__new__(fresh.Local)
        session.gateway_witnesses = set()
        for key in fresh.METRICS:
            row,_ = fresh.gateway_cases(inventory,key)
            case,spec = fresh.resolve(row,True)
            cmd = fresh.command(case,spec,Path('/tmp'),fresh.APKS_DIR)
            with patch.object(fresh,'launch') as launch,patch.object(fresh,'gateway_receipt') as receipt:
                session.execute_client(cmd,env={'PW_SITE':'/test'})
                self.assertEqual(launch.call_args.args[0],['node',HERE/'gateway-client.cjs','fresh',key,*spec.args])
                receipt.assert_called_once_with(Path('/test'),key)
        self.assertEqual(session.gateway_witnesses,set(fresh.METRICS))
        for broken in [rows(),inventory+[provider],inventory[:-1]+[dict(provider,witnesses=['callback'])]]:
            with self.assertRaises(ValueError):fresh.gateway_cases(broken,fresh.GATEWAY)
        with tempfile.TemporaryDirectory() as tmp, patch.object(fresh.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=os.getuid())):
            home = Path(tmp)
            marker = home/'observed'
            key = fresh.METRICS[0]
            marker.write_text(key+'\n')
            marker.chmod(0o600)
            with self.assertRaises(RuntimeError):fresh.gateway_receipt(home,key)
            marker.write_text(key+'\n'+fresh.GATEWAY+'\n')
            fresh.gateway_receipt(home,key)
            for other in (fresh.METRICS[1],fresh.CORPUS):
                with self.assertRaises(RuntimeError):fresh.gateway_receipt(home,other)
            marker.chmod(0o644)
            with self.assertRaises(RuntimeError):fresh.gateway_receipt(home,key)

    def test_bounded_workplace_diagnostics_preserve_incomplete_cycle(self):
        import lane_cycle
        project=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['project']
        prefix='[ 5.006] p0-cold-observer[12]: '
        try:
            lane_cycle.operation('unreviewed-text')
        except PermissionError as error:
            report=lane_cycle.fault(error)
        self.assertRegex(report,r'^fault lane_cycle [1-9][0-9]{0,3} permission$')
        reply=b'install\nnative forgejo\nrestart\n'+report.encode()+b'\n'
        self.assertNotEqual(reply,lane_cycle.receipt('forgejo'))
        with patch('builtins.print') as output:
            self.assertEqual(lane_cycle.failure('forgejo',reply),'restart')
            line=' '.join(output.call_args.args)
            output.reset_mock()
            for invalid in (line+' detail',line.replace('permission','untrusted'),line.replace('lane_cycle','private')):
                self.assertIsNone(project(prefix+invalid))
            self.assertEqual(lane_cycle.failure('forgejo',b'install\nfault untrusted 4 timeout\n'),'receipt')
            output.assert_not_called()
            self.assertIsNone(project(prefix+line))
            output.assert_called_once_with(line,flush=True)
            output.reset_mock()
            self.assertIsNone(project(prefix+'CA Workplace missing: unexpected'))
            output.assert_not_called()
            self.assertEqual(lane_cycle.failure('private',b'install\nnative planka\nnative matrix\n'),'receipt')
            output.assert_called_once_with('CA Workplace missing:','forgejo',flush=True)
            for phase in ('browser','password','otp','callback'):
                output.reset_mock()
                line='CA Workplace fault: issuer 138 '+phase
                for bad in (line+' unsafe',line.replace('issuer','diagnostic'),line+'s'):
                    self.assertIsNone(project(prefix+bad))
                output.assert_not_called()
                self.assertIsNone(project(prefix+line))
                output.assert_called_once_with(line,flush=True)
                output.reset_mock()
                self.assertEqual(lane_cycle.failure('forgejo',b'install\nnative forgejo\nrestart\nfault issuer 138 '+phase.encode()+b'\n'),'restart')
                output.assert_called_once_with('CA Workplace fault:','issuer','138',phase,flush=True)

    def test_disposable_workplace_subject(self):
        import lane_cycle
        pin = b'a'*64
        for invalid in [b'issuer '+pin+b'\n',b'static '+pin[:-1],b'other '+pin,b'issuer '+pin.upper()]:
            with self.assertRaises(PermissionError): lane_cycle.selection(invalid)
        for mode, ids in [('static',['lifecycle']),('issuer',['access','lifecycle','agent-operation']),
                          ('linked',['access','lifecycle','agent-operation']),
                          ('isolation',['access','lifecycle','agent-operation','isolation']),
                          ('persistence',['access','lifecycle','agent-operation','persistence','matrix.encrypted-reply']),
                          ('board',['access','lifecycle','agent-operation','planka.move-comment'])]:
            method,bound,checks = lane_cycle.selection(mode.encode()+b' '+pin)
            self.assertEqual((method,bound),(mode,pin.decode()))
            self.assertEqual([r['id'] for r in checks],['workplace.'+item for item in ids])
            self.assertTrue(all(r['witnesses'] for r in checks))
        with patch.object(subprocess,'run') as launch:
            with self.assertRaisesRegex(PermissionError,'nested Workplace retired'):
                lane_cycle.exercise('static',pin.decode())
            for request in ('workplace.private','workplace.integrated','workplace.lifecycle',
                            'workplace.searxng.real-search','provider.matrix-authentication-service','provider.synapse'):
                with patch.object(sys,'argv',['fresh.py',request]),self.assertRaisesRegex(PermissionError,'independent sibling'):
                    fresh.run()
            launch.assert_not_called()
        self.assertFalse(hasattr(lane_cycle,'client'))
        with self.assertRaises(PermissionError): lane_cycle.exercise('board',pin.decode())
        with self.assertRaises(PermissionError): lane_cycle.exercise('issuer',pin.decode(),client_home=Path('/tmp'))
        launcher = runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['run']
        with self.assertRaisesRegex(RuntimeError,'authorization'):
            launcher(None,None,None,journey='workplace.lifecycle')
        with self.assertRaisesRegex(RuntimeError,'standalone Workplace'):
            launcher(None,None,None,journey='workplace.lifecycle',disruptive=True)
        with self.assertRaisesRegex(RuntimeError,'unexpected Workplace'):
            launcher(None,None,None,journey='integrated',static=True)

    def test_native_groups_require_original_graph_and_separate_search_authority(self):
        import lane_cycle,lane_group
        from workplace_plan import native_order,LANE_FIXTURES,MIXED_MODES
        entry=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))
        pin=b'a'*64
        _,_,full=lane_cycle.selection(b'integrated '+pin)
        _,_,private=lane_cycle.selection(b'private '+pin)
        self.assertEqual((len(full),len(private)),(20,19))
        self.assertEqual(private,[r for r in full if r['id']!='workplace.searxng.real-search'])
        fixtures={key:('direct' if mode in MIXED_MODES else 'sso') for mode,(_,key) in LANE_FIXTURES.items() if mode!='search'}
        inventory=full+[dict(id=key,auth=auth) for key,auth in fixtures.items()]
        for group,selected in [('private',private),('integrated',full)]:
            key='workplace.'+group
            self.assertEqual(lane_cycle.operation(group),key)
            with self.assertRaisesRegex(RuntimeError,'sibling launcher'):entry['scoped'](key,'sso')
            with self.assertRaises(RuntimeError):entry['scoped'](key,'direct')
            with self.assertRaisesRegex(RuntimeError,'authorization'):
                entry['run'](None,None,None,journey=key,disruptive=True,real_search=group=='private')
            with self.assertRaises(PermissionError):lane_cycle.exercise(group,pin,client_home=Path('/tmp'))
            lane_group.contracts(group,inventory,selected)
            for changed in [inventory[:-1],inventory[1:],inventory+[dict(id=fresh.CORPUS)],
                            inventory+[inventory[-1]],inventory[:-1]+[dict(inventory[-1],auth='sso')]]:
                with self.assertRaises((PermissionError,ValueError)):lane_group.contracts(group,changed,selected)
            with self.assertRaises(PermissionError):lane_group.contracts(group,inventory,selected[::-1])
            receipt=lane_cycle.receipt(group).decode().splitlines()
            self.assertEqual(receipt,['install',*('native '+app for app in native_order(group)),'restart','device-retained','verified'])
        self.assertEqual(native_order('integrated'),['searxng',*native_order('private')])

    def test_native_group_descriptors_are_private_and_single_use(self):
        from contextlib import ExitStack
        import lane_cycle,lane_group,lane_link,os,socket
        with ExitStack() as stack:
            wire,peer=map(stack.enter_context,socket.socketpair())
            tap=stack.enter_context(open(os.devnull,'rb'))
            blocked=stack.enter_context(lane_group.descriptors(tap,wire))
            with self.assertRaises(OSError): lane_group.receive(blocked.fileno(),stack)
            with patch.object(lane_link,'verify') as verify:
                with lane_group.descriptors(tap,wire) as source, ExitStack() as own:
                    fd,session=lane_group.receive(source.fileno(),own)
                    verify.assert_called_once_with(fd)
                    self.assertFalse(os.get_inheritable(fd) or os.get_inheritable(session.fileno()))
                    session.sendall(b'run\n')
                    self.assertEqual(peer.recv(12),b'run\n')
                with self.assertRaises(OSError):os.fstat(fd)
                self.assertEqual(session.fileno(),-1)
                with self.assertRaises(PermissionError):lane_group.receive(wire.fileno(),stack)
                with self.assertRaises(PermissionError):lane_cycle.exercise('board','0'*64,wire=wire)

    def test_native_group_handoffs_preserve_order_owner_and_guest_witnesses(self):
        import base64,os,socket
        from contextlib import ExitStack
        from unittest.mock import Mock
        import lane_group,paired_native,principals,shared_vm
        from workplace_plan import HANDOFFS,SCOPED,native_order
        from disposable_vm import expected_handoff
        def trial(fault):
            completed=[]
            launched=[]
            def board(access,env,*,integrated):
                self.assertTrue(integrated)
                self.assertEqual(env['PW_WORKPLACE_OWNER'],'enroll')
                (Path(env['PW_SITE'])/'owner-return').write_bytes(b'return')
                launched.append('planka')
            def run(name,env,*args,**kwargs):
                path=Path(env['PW_SITE'])
                if name in ('homeassistant','jellyfin','mastodon'):
                    self.assertEqual(env['PW_WORKPLACE_OWNER'],'return')
                    self.assertFalse((path/'owner-mailbox').exists())
                    self.assertEqual((path/'owner-issuer').read_bytes(),b'return')
                if name=='grafana': self.assertTrue((path/'dashboard-grants').is_file())
                launched.append(name)
            with ExitStack() as stack, tempfile.TemporaryDirectory() as home:
                client,peer=map(stack.enter_context,socket.socketpair())
                for i,name in enumerate(HANDOFFS,1):
                    suite='localmail-direct' if name=='stalwart' else SCOPED[name]
                    peer.sendall(f'FULL-CASE {i}\n'.encode())
                    items=expected_handoff(suite)
                    if name=='grafana': items.add('dashboard-grants')
                    for item in items:
                        value=b'login=labowner\n' if item=='owner-issuer' else b'fixture'
                        if fault=='owner' and name=='homeassistant':value=b'changed'
                        peer.sendall(b'ITEM '+item.encode()+b' '+base64.b64encode(value)+b'\n')
                    peer.sendall(b'READY\n')
                    if name=='forgejo' and fault!='forgejo':peer.sendall(b'FORGEJO-RETURNED 1\n')
                    if name=='matrix' and fault!='matrix':peer.sendall(b'MAS-LINKED\n')
                    peer.sendall(f'FULL-END {i} ok\n'.encode())
                peer.sendall(b'FULL-WORKPLACE-END\n' if fault!='end' else b'FULL-COMPLETE\n')
                peer.shutdown(socket.SHUT_WR)
                stack.enter_context(patch.object(principals,'initialize'))
                stack.enter_context(patch.object(shared_vm,'install_site_trust'))
                stack.enter_context(patch.object(paired_native,'lane_bindings',return_value={'research':{}}))
                stack.enter_context(patch.object(paired_native,'mail'))
                stack.enter_context(patch.object(paired_native,'board',board))
                stack.enter_context(patch.object(paired_native,'run_client',run))
                stack.enter_context(patch('builtins.print'))
                if fault:
                    with self.assertRaises((RuntimeError,PermissionError)):
                        lane_group.clients('private',Mock(),home,client,completed.append)
                    if fault in ('forgejo','matrix'):self.assertNotIn(fault,completed)
                else:
                    lane_group.clients('private',Mock(),home,client,completed.append)
                    self.assertEqual(completed,native_order('private'))
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(peer.makefile('rb').read(),b'start\n'+b'run\n'*13+b'done\n')
                self.assertEqual(len(set(launched)),len(launched))
                self.assertFalse(os.listdir(home))
        for fault in ('forgejo','matrix','owner','end',None):
            with self.subTest(fault=fault):trial(fault)

    def test_lane_cannot_substitute_reads_or_repeat_writes(self):
        from workplace_plan import NATIVE
        import native
        self.assertEqual(set(native.LANE_CALLS),set(NATIVE)-{'planka','searxng','stalwart'})
        for app in native.LANE_CALLS:
            for trace in native.sequences(app):
                options = native.sequences(app)
                self.assertLessEqual(len(trace),24)
                for verb in trace:
                    self.assertNotIn([],options)
                    options = native.advance(options,[verb])
                self.assertIn([],options)
                with self.assertRaises(PermissionError):native.advance(options,[trace[-1]])
        for app,trace in [('donetick','show do do'),('matrix','init first-device join subscribe poll reply reply'),
                          ('forgejo','issue issue'),('grafana','search '+'query '*14),('seafile','libraries files')]:
            options = native.sequences(app)
            with self.assertRaises(PermissionError):
                for verb in trace.split():options=native.advance(options,[verb])

    def test_native_socket_rejects_incomplete_or_duplicate_effects(self):
        import native
        from unittest.mock import Mock
        driver = '''import json,os,socket,sys
sock=socket.socket(fileno=int(os.environ['P0_NATIVE_LANE_FD']))
for verb in sys.argv[1:]:
    msg=dict(grant=dict(service='donetick'),args=[verb,'1'],body=None)
    sock.sendall(json.dumps(msg).encode()+b'\\n')
    assert sock.recv(64)==b'{}\\n'
'''
        popen = subprocess.Popen
        for trace,expected,error in [('show do show',3,None),('show do',2,native.ClientExit),
                                     ('show do do',2,PermissionError),('do show',0,PermissionError)]:
            access=Mock()
            access.request.return_value={}
            def start(cmd,**kwargs):
                self.assertEqual(cmd[1].name,'donetick.cjs')
                return popen([sys.executable,'-IBc',driver,*trace.split()],**kwargs)
            with self.subTest(trace=trace),patch.object(native.subprocess,'Popen',start):
                args=('donetick',{},access,dict(actor='test',lane='lane'),5)
                if error:
                    with self.assertRaises(error):native.lane_driver(*args)
                else:
                    native.lane_driver(*args)
                self.assertEqual(access.request.call_count,expected)
                for call in access.request.call_args_list:
                    self.assertEqual(call.args,('native-test',))
                    self.assertEqual(call.kwargs['lane'],'lane')

    def test_linked_peer_is_not_a_services_interface(self):
        import lane_link as link
        import struct
        with patch.object(link.sp,'run') as call:
            with self.assertRaises(PermissionError):link.configure('default')
            call.assert_not_called()
            link.configure(link.NS)
            for row in call.call_args_list:
                self.assertEqual(row.args[0][:4],['ip','netns','exec','p0-ca-peer'])
            self.assertEqual(call.call_args_list[0].kwargs['input'].count(b'policy drop'),3)
            self.assertIn(b'ip saddr 10.77.0.2 ip daddr 10.77.0.1 tcp dport 443 accept',link.RULES)
            self.assertNotIn(b'dport 22',link.RULES)
            self.assertNotIn(b'2993',link.RULES)
            call.reset_mock()
            link.configure(link.NS,mail=True)
            rules = call.call_args_list[0].kwargs['input']
            self.assertEqual(rules.count(b'{ 443, 2465, 2993 }'),2)
            self.assertEqual(rules.replace(b'{ 443, 2465, 2993 }',b'443'),link.RULES)
        from installed import transport
        with self.assertRaises(PermissionError),transport(mail=True):
            self.fail('mail admitted for installed operator')
        for name,flags in [(b'eth0',link.FLAGS),(b'ca-peer',1)]:
            with patch.object(link.fcntl,'ioctl',return_value=struct.pack('16sH',name,flags)),self.assertRaises(PermissionError):
                link.verify(7)
        with patch.object(link.fcntl,'ioctl',return_value=struct.pack('16sH',b'ca-peer',link.FLAGS)):
            link.verify(7)
        with link.peer('issuer',None) as fd:self.assertEqual(fd,subprocess.DEVNULL)
        launcher=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['run']
        with self.assertRaisesRegex(RuntimeError,'sibling launcher'):
            launcher(None,None,None,journey='workplace.lifecycle',disruptive=True,static=True,linked=True)

    def test_workplace_issuer_only_uses_selected_immutable_image(self):
        from lane_admission import issuer_image
        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess,'check_output') as load:
            share=Path(tmp)
            index=share/'images.tsv'
            archive=share/'images/keycloak.oci'
            archive.parent.mkdir()
            with self.assertRaises(FileNotFoundError):issuer_image(share)
            archive.touch()
            pin='b'*64
            row='keycloak.oci\t'+pin+'\n'
            for bad in ('',row+row,row.upper(),row+'keycloak.oci\tbroken\n'):
                index.write_text(bad)
                with self.assertRaises(PermissionError):issuer_image(share)
            index.write_text(row)
            archive.unlink();archive.symlink_to(index)
            with self.assertRaises(PermissionError):issuer_image(share)
            load.assert_not_called()
            archive.unlink();archive.touch()
            for reply in (b'',b'a'*64+b'\n',(pin+'\n').encode()*2):
                load.return_value=reply
                with self.assertRaises(PermissionError):issuer_image(share)
            load.return_value=(pin+'\n').encode()
            self.assertEqual(issuer_image(share),pin)
            self.assertEqual(load.call_args.args[0],['podman','pull','--quiet','oci-archive:'+str(archive)])

    def test_task_client_and_postgres_must_agree_to_the_microsecond(self):
        import calendar,os,task_case
        pin=b'cc1de630221a71c25b96f1c5560fe96ef37884759c925983d53429d5c531b81d'
        due=calendar.timegm((2027,1,15,8,0,0))*1000000
        row=['Water basil 123456abcd',42,1,7,'taskdoer',due,due+86400_000000,due+30123456,True]
        def reply(*records):return b''.join(json.dumps(r).encode()+b'\n' for r in records)
        with tempfile.TemporaryDirectory() as tmp,patch.object(task_case.sp,'run') as sql:
            home=Path(tmp)
            marker=home/'donetick.sha256'
            marker.write_bytes(pin)
            marker.chmod(0o600)
            uid=os.getuid() or 99
            with self.assertRaises(PermissionError):task_case.verify(home,0)
            sql.assert_not_called()
            sql.return_value.stdout=reply(row)
            if os.getuid():task_case.verify(home,uid)
            with self.assertRaises(RuntimeError):task_case.verify(home,uid+1)
            text=sql.call_args.kwargs['input']
            self.assertTrue(text.startswith(b'BEGIN READ ONLY;') and text.endswith(b'ROLLBACK;'))
            self.assertNotIn(pin,text)
            for bad in [reply(),reply(row,row),reply([*row[:-1],False]),reply([*row[:-2],row[-2]+1,True])]:
                sql.return_value.stdout=bad
                with self.assertRaises((AssertionError,ValueError,RuntimeError)):task_case.verify(home,uid)
            with patch.object(task_case,'verify',side_effect=RuntimeError) as verify,patch.object(fresh,'launch'):
                session=object.__new__(fresh.Local)
                with patch.object(session,'client_uid',return_value=uid), self.assertRaises(RuntimeError):
                    session.execute_client(['node',fresh.JOURNEYS/'donetick/web.cjs','--direct'],env={'PW_SITE':tmp})
                verify.assert_called_once_with(home,uid)

    def test_timer_reboot_cli_still_requires_reviewed_media(self):
        script=ROOT/'image/test-assurance-ovmf.py'
        cmd=[sys.executable,'-IB',str(script),str(script),str(HERE),'--sha256','0'*64,'--reboot']
        for args,reason in [(['--journey','returning-metrics','--scheduled'],'reviewed image SHA-256 required'),
                            (['--journey','integrated'],'restore or reboot requires the scoped Prometheus SSO fixture'),
                            (['--scheduled'],'scheduled proof requires returning-metrics')]:
            result=subprocess.run(cmd+args,capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,1)
            self.assertIn(reason,result.stderr)

    def test_workplace_cycle_keeps_both_boot_witnesses(self):
        import lane_cycle
        import diagnostic
        image = Path('workplace.qcow2')
        phases = []
        with patch.object(diagnostic.shutil,'copyfile'), patch.object(diagnostic,'seed') as seed, \
                patch.object(diagnostic,'boot',side_effect=[None,RuntimeError('failed restart')]) as boot:
            with self.assertRaisesRegex(RuntimeError,'failed restart'):
                diagnostic.cycle(image,progress=phases.append)
            seed.assert_called_once_with()
            self.assertEqual(tuple(phases),lane_cycle.PHASES)
            self.assertEqual([call.args for call in boot.call_args_list],[(image,p,None) for p in phases])
            self.assertTrue(all(not call.kwargs for call in boot.call_args_list))
        for old in (dict(nested=True),dict(tap=9),dict(native=True),dict(board=lambda _:None)):
            with self.assertRaises(TypeError):diagnostic.cycle(image,**old)
        with self.assertRaises(TypeError):diagnostic.boot(image,'install',nested=True)
        self.assertEqual(lane_cycle.receipt('linked'),b'install\nrestart\nverified\n')
        self.assertEqual(lane_cycle.receipt('board'),b'install\nnative board\nrestart\nverified\n')
        self.assertNotEqual(lane_cycle.receipt('board'),lane_cycle.receipt('forgejo'))
        self.assertEqual(lane_cycle.receipt('persistence'),b'install\nnative matrix\nrestart\ndevice-retained\nverified\n')
        self.assertNotEqual(lane_cycle.operation('persistence'),lane_cycle.operation('matrix'))
        with patch.object(diagnostic,'ssh'), patch.object(diagnostic.terminal,'device_digest',return_value='b'*64):
            self.assertEqual(diagnostic.device_state(),'b'*64)
            with self.assertRaises(RuntimeError):diagnostic.device_state('a'*64)
        policy = diagnostic.full_policy(8)
        regular = policy.arguments()
        nested = policy.arguments(nested=True)
        self.assertNotIn('reserve=off',' '.join(regular))
        self.assertEqual(sum('reserve=off' in part for part in nested),2)
        self.assertEqual(nested[:2],regular[:2])
        self.assertEqual(nested[5],regular[5])
        self.assertIn('requested-size=0',nested[5])
        self.assertIn(f'memory-backend-ram,id=p0-base,size={policy.base},reserve=off',nested)

    def test_reject_changed_driver_claim(self):
        for mode,count in [('sso',32),('direct',29)]:
            selected = rows(mode)
            self.assertEqual(len(selected),count)
            for row in selected:
                case,spec = fresh.resolve(row,mode=='sso')
                self.assertTrue((fresh.JOURNEYS/case[0]/spec.script).is_file())
                with self.assertRaises(ValueError):
                    fresh.resolve(dict(row,witnesses=[]),mode=='sso')

    def test_mariadb_integrated_requires_explicit_cut_and_original_office(self):
        import hashlib,mariadb_restore as db
        cases=rows()+[dict(id=db.PROVIDER,client='provider',witnesses=db.CHECKS)]
        plan=json.dumps({'functional':cases}).encode()
        report=dict(planSha256=hashlib.sha256(plan).hexdigest(),checks={
            'availability.p0v3-vm-mariadb':'passed','availability.p0v3-vm-seafile-backend':'passed'})
        with patch.object(db.sp,'run') as command:
            command.return_value.stdout=(db.PIN+'\n').encode()
            with self.assertRaises(PermissionError):db.fingerprint(plan,report,'initial')
            command.assert_not_called()
            for phase in ('initial','returning'):self.assertEqual(db.fingerprint(plan,report,phase,integrated=True),db.PIN)
            self.assertEqual([call.args[0][-1] for call in command.call_args_list],['ca-seed','ca-verify','ca-verify'])
            command.reset_mock()
            broken=json.dumps({'functional':[r for r in cases if r['id']!='seafile.share-revoke']}).encode()
            with self.assertRaises(PermissionError):db.fingerprint(broken,dict(report,planSha256=hashlib.sha256(broken).hexdigest()),'initial',integrated=True)
            command.assert_not_called()

    def test_mariadb_restore_never_reseeds_returning_site(self):
        import hashlib
        import mariadb_restore as db
        plan = json.dumps({'functional':[dict(id='onlyoffice.coedit',auth='direct'),
            dict(id=db.PROVIDER,client='provider',witnesses=db.CHECKS)]}).encode()
        report = dict(planSha256=hashlib.sha256(plan).hexdigest(),checks={
            'availability.p0v3-vm-mariadb':'passed','availability.p0v3-vm-seafile-backend':'passed'})
        run = runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['run']
        with self.assertRaisesRegex(RuntimeError,'cold restore'):
            run(None,None,None,journey=db.PROVIDER,mode='direct',disruptive=True)
        with self.assertRaisesRegex(RuntimeError,'authorization'):
            run(None,None,None,journey=db.PROVIDER,mode='direct',restore_store=ROOT)
        with patch.object(db.sp,'run') as command:
            command.return_value.stdout = (db.PIN+'\n').encode()
            for phase in ('initial','returning'):
                self.assertEqual(db.fingerprint(plan,report,phase),db.PIN)
            self.assertEqual([call.args[0][-1] for call in command.call_args_list],['ca-seed','ca-verify','ca-verify'])
            command.reset_mock()
            with self.assertRaises(PermissionError):db.fingerprint(plan+b' ',report,'initial')
            with self.assertRaises(PermissionError):db.fingerprint(plan,report,'retry')
            command.assert_not_called()
            command.return_value.stdout = b'0'*64+b'\n'
            with self.assertRaises(RuntimeError):db.fingerprint(plan,report,'initial')
            command.assert_called_once()

    def test_installed_element_original_links_and_encrypted_pair(self):
        from unittest.mock import patch
        from uuid import uuid4
        import mas_case as chat
        subjects=[str(uuid4()) for _ in chat.CAST]
        links=[[name,str(uuid4()),sub,str(chat.UPSTREAM),False]
               for name,sub in zip(chat.CAST.values(),subjects,strict=True)]
        with patch.object(chat,'scope',return_value=dict(subjects=subjects)),patch.object(chat,'links') as found:
            found.return_value=links
            self.assertEqual(chat.bind()['mas'],[row[1] for row in links])
            for column,wrong in enumerate(['chatbob',links[1][1],subjects[2],str(uuid4()),True]):
                changed=links[0].copy();changed[column]=wrong
                found.return_value=[changed,*links[1:]]
                with self.assertRaises(PermissionError):chat.bind()
        room='!privateRoom:matrix.p0.home.arpa'
        a,b=[[room,'$'+str(uuid4()),'@'+name+':matrix.p0.home.arpa','m.room.encrypted',True] for name in chat.ACTORS]
        with patch.object(chat,'events') as found:
            found.return_value=[a,b]
            self.assertEqual(chat.conversation(),f'{room}\n{a[1]}\n{b[1]}\n'.encode())
            for column,wrong in enumerate(['!otherRoom',a[1],a[2],'m.room.message',False]):
                changed=b.copy();changed[column]=wrong;found.return_value=[a,changed]
                with self.assertRaises(PermissionError):chat.conversation()
            for found.return_value in ([b,a],[a],[a,b,b]):
                with self.assertRaises((ValueError,PermissionError)):chat.conversation()

    def test_mas_phone_retirement_preserves_the_original_web_device(self):
        import mas_case as chat
        from unittest.mock import patch
        from uuid import uuid4
        web=[str(uuid4()),True,False,['OriginalWeb']]
        native=[str(uuid4()),False,False,['OriginalPhone']]
        ended=[native[0],False,True,native[3]]
        for key in (chat.PHONE,chat.MOBILE):
            record=dict(journey=key)
            with patch.object(chat,'sessions') as found:
                found.return_value=[web,native];pair=chat.paired(record)
                found.return_value=[web,ended];chat.retired(record,pair)
                for rows in ([web,native],[web],[web,ended,ended],[web,[str(uuid4()),*ended[1:]]],
                             [[web[0],True,True,web[3]],ended],[web,[*ended[:3],web[3]]]):
                    found.return_value=rows
                    with self.assertRaises(PermissionError):chat.retired(record,pair)
                for rows in ([native,web],[web,ended],[web,[*native[:3],web[3]]]):
                    found.return_value=rows
                    with self.assertRaises(PermissionError):chat.paired(record)

    def test_livekit_room_receipt_rejects_mixed_or_excess_members(self):
        import mas_case as chat
        from unittest.mock import patch
        for key in chat.CALLS:
            actors=chat.CASTS[key];room='!call-room:matrix.p0.home.arpa'
            a,b,v=[['@'+name+':matrix.p0.home.arpa'] for name in actors.values()]
            with patch.object(chat,'rooms',return_value=[[room]]),patch.object(chat,'query') as query:
                query.return_value=[a,b];self.assertEqual(chat.call_receipt(key),(room+'\n').encode())
                for query.return_value in ([a,v],[a,b,v],[a],[a,a]):
                    with self.assertRaises(PermissionError):chat.call_receipt(key)

    def test_matrix_provider_requires_both_bound_subjects(self):
        from uuid import uuid4
        import mas_case
        import lane_cycle
        users = [dict(username=name,id=str(uuid4()),enabled=True,groups=[]) for name in ('chatalice','chatbob')]
        lines = [row['username']+'|'+row['id']+'|'+str(mas_case.UPSTREAM)+'\n' for row in users]
        mas_case.check(users,''.join(lines))
        for text in (lines[0],lines[0]*2,''.join(lines[::-1]),''.join(lines).replace(users[1]['id'],users[0]['id']),
                     ''.join(lines).replace(str(mas_case.UPSTREAM),str(uuid4()))):
            with self.assertRaises(PermissionError):mas_case.check(users,text)
        with self.assertRaises(PermissionError):mas_case.check([users[0],dict(users[1],groups=['admin'])],''.join(lines))
        self.assertEqual(lane_cycle.operation('mas'),mas_case.PROVIDER)
        self.assertNotEqual(lane_cycle.operation('matrix'),mas_case.PROVIDER)
        _,_,checks = lane_cycle.selection(b'mas '+b'a'*64)
        self.assertEqual(checks[-1],mas_case.CONTRACT)
        self.assertEqual(checks[-2]['id'],'workplace.matrix.encrypted-reply')

    def test_synthetic_edge_enforces_signed_crl_and_distinct_authority(self):
        import socket,ssl,hashlib
        from concurrent.futures import ThreadPoolExecutor
        import edge_rehearsal as rehearsal
        launcher=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))
        with self.assertRaises(RuntimeError):launcher['run'](None,None,None,journey=rehearsal.KEY)
        with self.assertRaises(RuntimeError):launcher['scoped'](rehearsal.KEY,'direct')
        self.assertNotEqual(rehearsal.KEY,rehearsal.edge.PROVIDER)
        with tempfile.TemporaryDirectory() as directory,ThreadPoolExecutor(max_workers=1) as pool:
            root=Path(directory);leaf=rehearsal.fixture(root)
            server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(root/'edge/current/fullchain.pem',root/'edge/current/privkey.pem')
            seen=[];sessions=[]
            def sni(sock,name,context):
                seen.append(name)
                if name not in rehearsal.policy.HOSTS:return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            server.sni_callback=sni
            def serve(peer):
                with peer:
                    try:server.wrap_socket(peer,server_side=True).close()
                    except ssl.SSLError:pass
            def connect(address,timeout):
                self.assertEqual(address,('synthetic',8443))
                client,peer=socket.socketpair();client.settimeout(timeout);peer.settimeout(timeout)
                sessions.append(pool.submit(serve,peer))
                return client
            with patch.object(socket,'create_connection',side_effect=connect):
                self.assertEqual(rehearsal.witness(root,leaf,'synthetic'),hashlib.sha256(leaf).hexdigest())
                self.assertEqual(seen,[*rehearsal.policy.HOSTS,rehearsal.policy.HOSTS[0],
                    *(k+'.'+rehearsal.policy.ZONE for k in sorted(rehearsal.policy.PRIVATE)),'unlisted.invalid'])
                (root/'revoked.pem').write_bytes((root/'valid.pem').read_bytes())
                with self.assertRaisesRegex(RuntimeError,'revoked synthetic leaf accepted'):
                    rehearsal.witness(root,leaf,'synthetic')
            for result in sessions:result.result()

    def test_synapse_needs_a_recovered_device_read(self):
        import lane_cycle
        from unittest.mock import Mock
        with patch.dict(sys.modules,admission=Mock()):
            import bound_ssh
        _,_,checks=lane_cycle.selection(b'synapse '+b'0'*64)
        self.assertEqual(lane_cycle.operation('synapse'),'provider.synapse')
        self.assertEqual([row['id'] for row in checks[-3:]],
                         ['workplace.persistence','workplace.matrix.encrypted-reply','provider.synapse'])
        self.assertEqual(checks[-1]['witnesses'],read(HERE/'providers.json')['synapse']['checks'])
        self.assertEqual(lane_cycle.receipt('synapse'),
                         b'install\nnative matrix\nrestart\ndevice-retained\ndecrypted\nverified\n')
        self.assertNotEqual(lane_cycle.receipt('synapse'),lane_cycle.receipt('persistence'))
        for options in ({'board':True},{'native':True}):
            with self.assertRaises(ValueError):bound_ssh.link_args(3,recovery=True,**options)
        args=bound_ssh.link_args(3,recovery=True)
        import base64
        encoded,=[arg.split('wp-device-reader=',1)[1] for arg in args if 'wp-device-reader=' in arg]
        self.assertEqual(base64.b64decode(encoded),(ROOT/'qualification/integrity/restore_device.py').read_bytes())
        self.assertFalse(any('wp-device-reader=' in arg for arg in bound_ssh.link_args(3,board=True,native=True)))

    def test_opensearch_cut_and_index_denial(self):
        from opensearch_restore import exercise
        calls=[];stored={}
        def request(role,method,path,body):
            calls.append((role,method));index=path.split('/')[1]
            if role=='admin':
                self.assertFalse(stored);stored.update(body)
                return 201,dict(result='created',_index=index,_id='one')
            if role=='node':return 403,dict(error=dict(type='security_exception'))
            return 200,dict(timed_out=False,_shards=dict(failed=0),hits=dict(total=dict(value=1,relation='eq'),
                hits=[dict(_id='one',_index=index,_source=stored)]))
        first=exercise('initial',b'site',request)
        self.assertEqual(first,exercise('returning',b'site',request))
        self.assertEqual(calls,[('admin','PUT')]+[('node','POST'),('reader','POST')]*2)
        stored['marker']='0'*64
        self.assertNotEqual(first,exercise('returning',b'site',request))
        with self.assertRaises(RuntimeError):exercise('returning',b'site',lambda *_:(404,{}))
        with self.assertRaises(PermissionError):exercise('restore-and-seed',b'site',request)

    def test_openbao_functional_authorization(self):
        import openbao_restore as bao
        for phase in ('initial','returning'):
            auth=dict(phase=phase,journey=bao.PROVIDER,site='site',boot='boot',planSha256='a'*64)
            valid=dict(auth,isolated=True,syntheticShares=True,coldRestore=phase=='returning')
            bao.authorize(phase,auth,valid)
            for change in (dict(syntheticShares=1),dict(isolated=False),dict(coldRestore=phase=='initial'),
                           dict(boot='other'),dict(site='other'),dict(phase='component'),dict(planSha256='b'*64)):
                with self.assertRaises(PermissionError):bao.authorize(phase,auth,dict(valid,**change))
            with self.assertRaises(PermissionError):bao.authorize(phase,auth,dict(auth,isolated=True,independentCustody=True,coldRestore=phase=='returning'))

    def test_openbao_custody_progress_and_recovery(self):
        from uuid import uuid4
        import openbao_restore as bao
        cluster=str(uuid4());boot=str(uuid4());record='demos/journey-'+'b'*32
        custodians=[str(uuid4()),str(uuid4())]
        requested=[]
        def run(phase,original=None,retired=403,*,fault=None):
            states=iter([(phase!='initial',True,0),(True,True,0),(True,True,1),(True,False,0)])
            def call(path,token=None):
                if path=='sys/seal-status':
                    init,sealed,progress=next(states)
                    if progress and fault=='progress':progress=True
                    if progress and fault=='initialized':init=False
                    return 200,dict(type='shamir',initialized=init,sealed=sealed,progress=progress,t=2,n=3,cluster_id=cluster)
                if path=='auth/token/lookup-self':return 200,dict(data=dict(policies=[bao.READER]))
                if path=='sys/auth':
                    errors={'wrapped':['1 error occurred:\n\t* permission denied\n\n'],
                            'extra':['permission denied','other'],'text':'permission denied'}
                    return 403,dict(errors=errors.get(fault,['permission denied']))
                n=int(path[-1]);meta=dict(version=n,destroyed=False,deletion_time='')
                if fault=='version' and n==1:meta['version']=True
                if fault=='destroyed':meta['destroyed']=0
                return 200,dict(data=dict(data=dict(value=str(n)),metadata=meta))
            def owner(action,params):
                if action=='commission':return dict(commissioned=True)
                if action=='original-cut':return original
                if action=='custodian':
                    requested.append(params['step'])
                    return dict(custodian=custodians[params['step']-1])
                return dict(cluster=cluster,reader=uuid4().hex,retiredStatus=retired,record=record)
            if phase=='component':return bao.component_readback('site',boot,owner,call)
            return bao.exercise(phase,'site',boot if original is None else str(uuid4()),owner,call)
        oracle=run('initial')
        self.assertEqual(run('component',oracle),oracle)
        with self.assertRaises(PermissionError):run('component',dict(oracle,boot=str(uuid4())))
        with self.assertRaises(PermissionError):bao.exercise('component','site',boot,None)
        with self.assertRaises(PermissionError):run('component',oracle,retired=200)
        self.assertEqual(run('returning',oracle)['versions'],oracle['versions'])
        with self.assertRaises(PermissionError):run('returning',dict(oracle,cluster=str(uuid4())))
        for status in (200,403.0):
            with self.assertRaises(PermissionError):run('initial',retired=status)
        self.assertEqual(run('initial',fault='wrapped')['versions'],oracle['versions'])
        for fault in ('version','destroyed','initialized','progress','extra','text'):
            with self.assertRaises(PermissionError):run('initial',fault=fault)
        requested.clear()
        for change in (dict(threshold=3),dict(shares=4),dict(shares=3.0)):
            with self.assertRaises(PermissionError):run('returning',dict(oracle,**change))
            self.assertEqual(requested,[])
        custodians[1]='00000000-0000-0000-0000-000000000000'
        with self.assertRaises(PermissionError):run('initial')
        custodians[1]=custodians[0]
        with self.assertRaises(PermissionError):run('initial')

    def test_openbao_synthetic_custodians_only_submit_their_original_share(self):
        import socket
        from unittest.mock import Mock
        from uuid import UUID
        launcher=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))
        with self.assertRaises(RuntimeError):launcher['run'](None,None,None,journey='rehearsal.openbao')
        with self.assertRaises(RuntimeError):launcher['scoped']('rehearsal.openbao','direct')
        script=runpy.run_path(str(ROOT/'image/tests/assurance-bao.py'))
        health=dict(cluster_id='original',initialized=True,sealed=False,standby=False)
        with patch.object(script['bao'],'api') as api,patch.object(script['time'],'sleep') as wait:
            api.side_effect=[(429,dict(health,standby=True)),(200,health)]
            script['active']('original')
            wait.assert_called_once_with(1)
            for invalid in (dict(health,standby=True),dict(health,cluster_id='other'),dict(health,sealed=True)):
                api.side_effect=[(200,invalid)]
                with self.assertRaises(PermissionError):script['active']('original')
            self.assertTrue(all(c.args==('sys/health',) for c in api.call_args_list))
        share=script['share'];request=Mock();identities=set()
        with patch.dict(share.__globals__,request=request):
            for slot,orders in enumerate([('initial','component'),('initial',),('component',)]):
                left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                with left,right:
                    left.settimeout(1);right.settimeout(1);part=str(slot)*32
                    script['send'](left,[slot,part])
                    for order in orders:script['send'](left,order)
                    share(right)
                    receipts=[script['receive'](left) for _ in orders]
                    self.assertTrue(all(item==receipts[0] for item in receipts))
                    self.assertEqual(set(receipts[0]),{'custodian'})
                    identities.add(UUID(receipts[0]['custodian']))
                    self.assertEqual(request.call_count,len(orders))
                    for item in request.call_args_list:
                        self.assertEqual(item.args,('PUT','sys/unseal',{'key':part}))
                    request.reset_mock()
            self.assertEqual(len(identities),3)
            left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            with left,right:
                script['send'](left,[2,'x'*32]);script['send'](left,'initial')
                with self.assertRaises(PermissionError):share(right)
                request.assert_not_called()

    def test_pack_rejects_inherited_private_playwright_modes(self):
        verify=runpy.run_path(str(ROOT/'image/pack-ca.py'))['verify_client_tree']
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/'ca'
            client=dest/'qualification/node_modules/playwright-core/index.js'
            client.parent.mkdir(parents=True)
            for path in client.parents:
                if path==Path(tmp):break
                path.chmod(0o755)
            with self.assertRaisesRegex(ValueError,'missing pinned'):verify(dest)
            client.touch()
            for mode in (0o660,0o640,0o664,0o666):
                client.chmod(mode)
                with self.assertRaisesRegex(ValueError,'unsafe public'):verify(dest)
            client.chmod(0o644)
            verify(dest)
            client.parent.chmod(0o750)
            with self.assertRaisesRegex(ValueError,'unsafe public'):verify(dest)
            client.parent.chmod(0o755)
            (dest/'outside').symlink_to(tmp)
            with self.assertRaisesRegex(ValueError,'external client'):verify(dest)

    def test_sibling_requires_pinned_transport_and_original_lane(self):
        import lane_peer as peer
        import uuid
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            home=Path(directory)
            cmd=peer.ssh(home,'caowner','worklane open assurance',terminal=True)
            self.assertIn('StrictHostKeyChecking=yes',cmd)
            self.assertIn('UserKnownHostsFile='+str(home/'known'),cmd)
            self.assertIn('ConnectionAttempts=1',cmd)
            self.assertIn('IdentityAgent=none',cmd)
            self.assertEqual(cmd[-2:],[f'caowner@{peer.HOST}','worklane open assurance'])
            with self.assertRaises(PermissionError):peer.ssh(home,'root','worklane list')
            for bad in ('worklane open assurance','worklane replace assurance arbitrary','worklane delete other --confirm','id; true'):
                with self.assertRaises(ValueError):peer.ssh(home,'caowner',bad)
            with patch.object(peer.sp,'run') as run:
                with self.assertRaises(FileNotFoundError):peer.disposable(home,'restart')
                lane=home/'lane.id';lane.write_bytes(b'unbound')
                with self.assertRaises(ValueError):peer.disposable(home,'restart')
                with self.assertRaises(PermissionError):peer.disposable(home,'install')
                run.assert_not_called()
                lane.write_text(str(uuid.uuid4()))
                run.return_value=SimpleNamespace(stdout=b'assurance\tstopped\n',returncode=0)
                with self.assertRaises(RuntimeError):peer.disposable(home,'restart')
                run.assert_called_once()
                self.assertEqual(run.call_args.args[0][-1],'worklane list')
        project=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))['project']
        self.assertIsNone(project('P0-SIBLING passed extra'))
        self.assertIsNone(project('P0-SIBLING failed otp extra'))
        marker='P0-SIBLING failed fixture-offer-3-321'
        self.assertEqual(project(marker),marker)
        for suffix in (' extra','0x','-1','\nsecret'):
            self.assertIsNone(project(marker+suffix))
        self.assertIsNone(project('P0-SIBLING failed fixture-private-1-50'))
        self.assertEqual(project('P0-SIBLING failed membership'),'P0-SIBLING failed membership')

    def test_sibling_search_requires_separate_authority_and_original_accounts(self):
        import base64,contextlib,socket,uuid
        from sibling_pair import Pair
        from search_case import originals
        from workplace_plan import SEARCH,PRIVATE_NATIVE,PRIVATE_CYCLE,INTEGRATED_CYCLE,sibling_site
        from paired_search import exercise
        from unittest.mock import Mock
        launcher=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))
        for selection in [dict(integrated_real_search=True),dict(integrated_real_search=True,disruptive=True),
                          dict(integrated_real_search=True,disruptive=True,private_cycle=True,isolated_search=8),
                          dict(real_search=True),dict(native=SEARCH,disruptive=True),
                          dict(real_search=True,disruptive=True),dict(isolated_search=8),
                          dict(real_search=True,private_native=True,disruptive=True,isolated_search=8)]:
            with self.assertRaises(RuntimeError):launcher['exercise'](None,None,None,None,None,**selection)
        names=('parked','research')
        users=[dict(serviceAccountClientId='p0-search-'+n,id=str(uuid.uuid4()),enabled=True,
                    groups=['/search-readers'] if n=='research' else []) for n in names]
        subjects=originals(dict(users=users))
        for changes in [dict(groups=['/search-readers']),dict(enabled=False),dict(id=subjects['research'])]:
            with self.assertRaises(PermissionError):originals(dict(users=[users[0]|changes,users[1]]))
        def token(name,slot):
            claims=dict(iss='https://auth.p0.home.arpa/realms/p0v3',azp='p0-search-'+name,sub=subjects[name])
            return 'a.'+base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')+'.'+slot
        lanes={n:str(uuid.uuid4()) for n in ('caowner','capeer')}
        ca='-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
        with tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp):
            home=Path.cwd();authority=launcher['commission'](SEARCH,home)
            self.assertTrue(sibling_site(SEARCH,authority));self.assertFalse(sibling_site(PRIVATE_NATIVE,authority))
            for key in authority:self.assertFalse(sibling_site(SEARCH,authority|{key:authority[key]+b'x'}))
            destination=home/'issued';destination.mkdir()
            integrated=launcher['commission'](INTEGRATED_CYCLE,destination)
            self.assertTrue(sibling_site(INTEGRATED_CYCLE,integrated))
            for mode in (SEARCH,PRIVATE_CYCLE,PRIVATE_NATIVE):self.assertFalse(sibling_site(mode,integrated))
            for key in integrated:
                self.assertFalse(sibling_site(INTEGRATED_CYCLE,integrated|{key:integrated[key]+b'x'}))
                self.assertFalse(sibling_site(INTEGRATED_CYCLE,{k:v for k,v in integrated.items() if k!=key}))
            send=Mock(side_effect=[{'status':403},{'result':{}},{'status':401},{'status':403},{'result':{}}])
            pair=Pair(SEARCH,home,lanes,ca,send)
            def call(name,slot,query='Debian documentation',owner=None):
                return pair.request('search-test',name=name,**pair.bindings[name],args=[query],
                                    token=token(owner or name,slot),account=subjects[name])
            for kwargs in [dict(name='research'),dict(name='parked',owner='research'),dict(name='parked',query='other')]:
                with self.assertRaises(PermissionError):call(slot='first',**kwargs)
            send.assert_not_called()
            call('parked','first');call('research','first')
            with self.assertRaises(PermissionError):call('research','replacement')
            call('research','first')
            with self.assertRaises(PermissionError):call('parked','first')
            call('parked','second');call('research','second')
            with self.assertRaises(PermissionError):call('research','third')
            self.assertEqual(send.call_count,5)
            (home/'bindings').mkdir(mode=0o700)
            with contextlib.ExitStack() as stack:
                broker,issuer=map(stack.enter_context,socket.socketpair())
                wrong={n:dict(sub=subjects[names[1-i]],token=token(n,'first')) for i,n in enumerate(names)}
                issuer.sendall(json.dumps(wrong).encode()+b'\n')
                access=Mock()
                with self.assertRaises(PermissionError):
                    exercise(access,dict(PW_SITE=tmp),broker,sibling=pair.bindings,subjects=subjects,counters=home/'counts')
                access.request.assert_not_called()
                issuer.settimeout(1)
                self.assertEqual(issuer.recv(2),b'I')

    def test_sibling_task_grant_only_reaches_one_bound_lane_once(self):
        import sibling_native
        import uuid
        lane=str(uuid.uuid4())
        grant=dict(service='donetick',origin='https://donetick-native.p0.home.arpa',auth='session',token='example-bearer')
        fields=dict(actor='caowner',name='research',lane=lane,tool=False,grant=grant,body=None)
        validate=runpy.run_path(str(ROOT/'workplace/tests/sibling_client.py'))['validate']
        with tempfile.TemporaryDirectory() as temp,patch.object(subprocess,'run') as run:
            home=Path(temp)
            ca='-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
            (home/'edge-ca.pem').write_text(ca)
            access=sibling_native.NativeLane(home,lane,'donetick')
            def send(verb='show',task='17',**changes):
                return access.request('native-test',args=[verb,task],**dict(fields,**changes))
            for bad in [dict(lane=str(uuid.uuid4())),dict(actor='capeer'),dict(name='parked'),dict(tool=True),
                        dict(body={}),dict(grant=dict(grant,origin='https://not-allowed.invalid'))]:
                with self.assertRaises(PermissionError):send(**bad)
            with self.assertRaises(PermissionError):send('do')
            run.assert_not_called()
            run.return_value.stdout=b'{"result":true}'
            self.assertEqual(send(),{'result':True})
            self.assertNotIn(grant['token'],str(run.call_args.args))
            self.assertEqual(run.call_args.args[0][-1],'worklane client assurance '+lane)
            item=json.loads(run.call_args.kwargs['input'])
            self.assertEqual(validate(item,lane,'donetick'),(grant,['show','17'],ca))
            for changed in [dict(lane=str(uuid.uuid4())),dict(args=['daily','17']),dict(args=['do','--help']),
                            dict(grant=dict(grant,auth='secretkey')),dict(ca=ca+ca),dict(command='id')]:
                with self.assertRaises((PermissionError,ValueError)):validate(dict(item,**changed),lane,'donetick')
            with self.assertRaises(PermissionError):send('do','18')
            with self.assertRaises(PermissionError):send('do',grant=dict(grant,token='other'))
            run.side_effect=subprocess.TimeoutExpired('ssh',1)
            with self.assertRaises(subprocess.TimeoutExpired):send('do')
            with self.assertRaises(PermissionError):send('do')
            with self.assertRaises(PermissionError):send('show')
            self.assertEqual(run.call_count,2)

    def test_native_sibling_fixtures_reject_cross_application_grants_and_writes(self):
        from sibling_native import NativeLane, SIBLING_POLICIES
        from sibling_client import ORIGINS, validate
        from workplace_plan import sibling_site
        import uuid
        lane=str(uuid.uuid4())
        resource=str(uuid.uuid4())
        tag='0123456789ab'
        cases={
            'jupyterhub':(dict(username='alice'),['execute'],dict(code='print("field-0123456789:", 27 * 18)')),
            'forgejo':({},['comment',resource,'handover-'+tag,'1','Review complete '+tag],None),
            'mastodon':({},['direct'],dict(recipient='labowner',text='Private review '+tag)),
            'firefly-iii':({},['expense','42'],dict(date='2026-12-20T11:11:11Z',description='Market visit '+tag,
                destination='Produce stall '+tag,amount='12.34',currency='EUR')),
            'grafana':({},['search','Scrape readings '+tag],None),
            'homeassistant':(dict(helpers=['input_boolean.hall_switch']),['virtual','input_boolean.hall_switch','on'],None),
            'wikijs':(dict(publishSite=resource),['publish',resource],dict(path='handbook/field-'+tag,
                       title='Field guide '+tag,content='Original instructions '+tag+'.')),
            'jellyfin':(dict(device='a'*32),['play','b'*32,'150','3'],None),
            'seafile':({},['draft',resource,'draft-0123456789abcdef.txt'],dict(text='Private review draft 0123456789abcdef\n')),
            'matrix':(dict(username='@chatbob:matrix.p0.home.arpa',key='k'*43,device='A'*16,
                           peer=dict(user='@chatalice:matrix.p0.home.arpa')),['init'],{}),
            'sogo':(dict(username='alice'),['contact'],dict(given='Field',family='Notes0123456789',email='0123456789@example.invalid')),
            'planka':({},['move','84','95','--position','65536'],dict(account='535')),
            'stalwart':(dict(username='alice@p0.home.arpa'),['send'],dict(recipient='bob@p0.home.arpa',
                        subject='Research handoff '+tag+'abcd',text='Meeting confirmed '+tag+'abcd')),
        }
        import lane_peer
        self.assertEqual(lane_peer.ssh(ROOT,'caowner','worklane create-client assurance')[-1],'worklane create-client assurance')
        self.assertEqual(lane_peer.ssh(ROOT,'capeer','worklane create-client assurance')[-1],'worklane create-client assurance')
        with self.assertRaises(ValueError):lane_peer.ssh(ROOT,'excluded','worklane create-client assurance')
        with self.assertRaises(ValueError):lane_peer.ssh(ROOT,'capeer','worklane create-client assurance',key='caowner')
        self.assertEqual(set(ORIGINS),set(cases)|{'donetick'})
        self.assertEqual(set(ORIGINS),set(SIBLING_POLICIES))
        launch=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))
        for app in ORIGINS:
            with self.subTest(app=app),tempfile.TemporaryDirectory() as temp:
                site=launch['commission'](app,Path(temp))
                self.assertTrue(sibling_site(app,site))
                self.assertIn(b'\nqbittorrent=not-accepted\n',site['p0-commission-v1'])
                for other in set(ORIGINS)-{app}:self.assertFalse(sibling_site(other,site))
                for name in site:
                    self.assertFalse(sibling_site(app,{**site,name:site[name]+b'x'}))
                self.assertFalse(sibling_site('searxng',site))
                self.assertFalse(sibling_site(app,{**site,'extra':b''}))
        ca='-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
        for app,(extra,args,body) in cases.items():
            with self.subTest(app=app):
                grant=dict(service=app,origin='https://'+ORIGINS[app]+'.p0.home.arpa',token='example-bearer',**extra)
                if app=='stalwart':grant['origin']='smtps://mail:2465'
                item=dict(lane=lane,grant=grant,ca=ca,args=args,body=body,tool=False)
                self.assertEqual(validate(item,lane,app),(grant,args,ca))
                with self.assertRaises(PermissionError):validate(item,lane,app,'capeer')
                with self.assertRaises(PermissionError):validate(item,lane,'donetick')
                for changed in [dict(args=args+['extra']),dict(grant=dict(grant,admin=True)),dict(tool=True),
                                dict(grant=dict(grant,origin='https://other.invalid')),dict(body=dict(body or {},extra=True))]:
                    with self.assertRaises(PermissionError):validate(dict(item,**changed),lane,app)
        with tempfile.TemporaryDirectory() as temp,patch.object(subprocess,'run') as run:
            home=Path(temp);(home/'edge-ca.pem').write_text(ca)
            lane_access=NativeLane(home,lane,'jupyterhub')
            user=dict(service='jupyterhub',origin='https://notebooks.p0.home.arpa',token='example',username='alice')
            def ask(args,body=None):
                return lane_access.request('native-test',actor='caowner',name='research',lane=lane,tool=False,
                                           grant=user,args=args,body=body)
            run.return_value.stdout=b'{"result":true}'
            ask(['whoami'])
            for code in ['print(3)','print("field-0123456789:", 27 * 18)\nprint(1)']:
                with self.assertRaises(PermissionError):ask(['execute'],dict(code=code))
            run.return_value.stdout=b'{}'
            with self.assertRaises(RuntimeError):ask(['execute'],cases['jupyterhub'][2])
            with self.assertRaises(PermissionError):ask(['execute'],cases['jupyterhub'][2])
            with self.assertRaises(PermissionError):ask(['whoami'])
            self.assertEqual(run.call_count,2)

    def test_sibling_direct_native_routes_precede_first_use(self):
        from sibling_native import token_routes,PRIVATE_NATIVE
        auth={'Authorization':{'name':'dashboard_token','pattern':'^Bearer glsa_[A-Za-z0-9_-]{20,256}$'}}
        dashboard=[dict(method=['GET'],path=['/api/search','/api/dashboards/uid/*'],header_regexp=auth),
                   dict(method=['POST'],path=['/api/dashboards/db','/api/ds/query'],header_regexp=auth)]
        same={'Origin':['https://firefly.p0.home.arpa']}
        personal=['/oauth/personal-access-tokens']
        delete={'name':'personal_delete','pattern':'^/oauth/personal-access-tokens/[A-Za-z0-9-]{1,128}$'}
        finance=[dict(method=['GET'],path=personal),dict(method=['POST'],path=personal,header=same),
                 dict(method=['DELETE'],path_regexp=delete,header=same)]
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'template'
            token_routes('donetick',path)
            def check(app,rules):
                path.write_text(json.dumps({'routes':[{'match':[r]} for r in rules]}))
                token_routes(app,path)
            for app,rules in [('grafana',dashboard),('firefly-iii',finance),(PRIVATE_NATIVE,dashboard+finance)]:
                check(app,rules)
                for bad in [[],rules+rules,*[rules[:i]+rules[i+1:] for i in range(len(rules))]]:
                    with self.assertRaises(PermissionError):check(app,bad)
            with self.assertRaises(PermissionError):check('firefly-iii',finance[:2]+[dict(finance[2],header={})])

    def test_sibling_grant_rotation_and_write_targets_are_bound_to_previous_replies(self):
        import sibling_native as native
        from sibling_client import ORIGINS
        import uuid
        lane=str(uuid.uuid4());owner=str(uuid.uuid4());other=str(uuid.uuid4())
        tag='0123456789ab';repo='handover-'+tag;project=[owner,repo];issue=project+['1']
        ca='-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
        with tempfile.TemporaryDirectory() as tmp,patch.object(native,'send') as wire:
            home=Path(tmp)
            for cert in ('edge','finance-ingress','seafile'):(home/(cert+'-ca.pem')).write_text(ca)
            def start(app):return native.NativeLane(home,lane,app)
            def ask(access,token,args,body=None,reply=True,**extra):
                grant=dict(service=access.app,origin='https://'+ORIGINS[access.app]+'.p0.home.arpa',token=token,**extra)
                wire.return_value=({'error':'denied-or-absent','status':reply} if reply in (401,403) else
                                   {'error':'git-authentication-required'} if reply=='git' else {'result':reply})
                return access.request('native-test',actor='caowner',name='research',lane=lane,tool=False,
                                      args=args,grant=grant,body=body)
            def refuse(*args,**kwargs):
                calls=wire.call_count
                with self.assertRaises(PermissionError):ask(*args,**kwargs)
                self.assertEqual(wire.call_count,calls)
            (home/'forgejo-run').write_text(tag)
            access=start('forgejo')
            refuse(access,'issue',['issue',owner,'handover-'+'f'*12,'1'])
            ask(access,'issue',['issue',*issue])
            refuse(access,'issue',['comment',other,repo,'1','Review complete '+tag])
            ask(access,'issue',['comment',*issue,'Review complete '+tag])
            refuse(access,'unrelated',['issue',*issue],reply=401)
            ask(access,'issue',['issue',*issue],reply=401)
            refuse(access,'issue',['comments',*issue])
            ask(access,'new',['comments',*issue]);ask(access,'new',['issue',*issue],reply=401)
            refuse(access,'issue',['repository',*project])
            ask(access,'read',['repository',*project]);ask(access,'read',['head',*project],username=other)
            ask(access,'read',['repository',*project],reply=401)
            refuse(access,'read',['head',*project],reply='git',username=owner)
            ask(access,'read',['head',*project],reply='git',username=other)
            self.assertEqual(access.options,[[]])
            access=start('firefly-iii')
            body=dict(description='Market visit '+tag,destination='Produce stall '+tag,date='2026-12-20T00:00:00Z',amount='12.34',currency='EUR')
            wallet=dict(id='42',attributes=dict(name='Household '+tag))
            ask(access,'first',['accounts'],reply=dict(data=[wallet]))
            refuse(access,'first',['expense','41'],body)
            ask(access,'first',['expense','42'],body)
            with self.assertRaisesRegex(RuntimeError,'missing refusal'):ask(access,'first',['accounts'],reply=403)
            refuse(access,'first',['accounts'],reply=401)
            access=start('seafile');name='Review '+tag+'abcd'
            ask(access,'key',['libraries'],reply=[dict(name=name,id=owner)])
            draft=['draft',owner,'draft-'+tag+'abcd.txt'];text=dict(text='Private review draft '+tag+'abcd\n')
            refuse(access,'key',['draft',other,draft[-1]],text)
            ask(access,'key',draft,text);refuse(access,'key',['files',other]);ask(access,'key',['files',owner])
            access=start('jellyfin');device=dict(device='1'*32)
            ask(access,'key',['whoami'],**device)
            ask(access,'key',['videos','Field Clock'],reply=dict(Items=[]),**device)
            refuse(access,'key',['play','2'*32,'150','3'],**device)
            item=dict(Id='3'*32,Name='Field Clock',MediaType='Video')
            ask(access,'key',['videos','Field Clock'],reply=dict(Items=[item]),**device)
            refuse(access,'key',['play','2'*32,'150','3'],**device)
            ask(access,'key',['play',item['Id'],'150','3'],**device)
            ask(access,'key',['whoami'],reply=401,**device)
            access=start('homeassistant');hall='input_boolean.hall_switch';lamp='input_boolean.porch_lamp'
            def switch(key,args,reply=True):return ask(access,key,args,reply=reply,helpers=[hall])
            switch('first',['state',hall]);switch('first',['virtual',hall,'on'])
            switch('first',['state',hall],401)
            with self.assertRaises(PermissionError):switch('first',['state',lamp])
            with self.assertRaises(PermissionError):switch('next',['state',hall])
            switch('next',['state',lamp]);switch('next',['state',hall],401)
            access=start('wikijs');title='Field guide '+tag
            ask(access,'first',['publish',owner],dict(title=title,path='handbook/field-'+tag,content='Original instructions '+tag+'.'),publishSite=owner)
            refuse(access,'first',['search',other,title],reply=403)
            ask(access,'first',['search',owner,title],reply=403)
            refuse(access,'first',['search',owner,title])
            ask(access,'next',['search',owner,title]);ask(access,'next',['search',owner,title],reply=403)

    def test_sibling_lease_is_exclusive_bound_and_always_removed(self):
        import os
        import sibling_client as client
        import uuid
        lease=runpy.run_path(str(ROOT/'workplace/clients/lane.py'))['lease']
        actor=client.identity(str(uuid.uuid4()),'caowner')
        grant=dict(service='mastodon',origin='https://social.p0.home.arpa',token='private-example')
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,P0_LANE_ID=actor['lane']):
            home=Path(tmp);root=home/'grants';who=home/'identity.json';who.write_text(json.dumps(actor))
            path=root/'mastodon.whoami.json'
            def execute(cmd,**kw):
                self.assertNotIn(grant['token'],str(cmd))
                self.assertEqual(path.stat().st_mode&0o777,0o600)
                self.assertEqual(lease('mastodon','whoami',actor=who,directory=root),grant)
                with self.assertRaises(FileNotFoundError):lease('mastodon','direct',actor=who,directory=root)
                self.assertEqual(kw['input'],b'')
                if cmd[0].endswith('/node'):
                    self.assertIn('mastodon_whoami',cmd[-1]);raise TimeoutError
                self.assertEqual(cmd,['/usr/local/bin/p0','--lane','mastodon','whoami'])
                return subprocess.CompletedProcess(cmd,0,b'{"result":true}')
            with patch.object(client,'GRANTS',root),patch.object(subprocess,'run',side_effect=execute) as run:
                self.assertEqual(client.invoke(actor,grant,['whoami']),{'result':True})
                self.assertFalse(path.exists())
                with self.assertRaises(TimeoutError):client.invoke(actor,grant,['whoami'],tool=True)
                self.assertFalse(path.exists())
                path.symlink_to(who)
                with self.assertRaises(FileExistsError):client.invoke(actor,grant,['whoami'])
                self.assertTrue(path.is_symlink());self.assertEqual(json.loads(who.read_bytes()),actor)
                root.chmod(0o755)
                with self.assertRaises(PermissionError):client.invoke(actor,grant,['whoami'])
                self.assertEqual(run.call_count,2)

    def test_sibling_matrix_binds_question_device_and_refreshed_access(self):
        from sibling_native import Conversation
        from sibling_client import matrix_request
        original=dict(username='@chatbob:matrix.p0.home.arpa',key='k'*43,device='A'*16,
                      peer=dict(user='@chatalice:matrix.p0.home.arpa',id='ALICE',signing='a'*43,curve='b'*43))
        body=dict(room='!private:matrix.p0.home.arpa',event='$question',expected='Review requested '+'a'*20)
        reply=dict(body,text='Native reply '+'b'*20)
        self.assertTrue(matrix_request(original,'reply',reply))
        self.assertFalse(matrix_request(original,'reply',dict(reply,text='arbitrary')))
        self.assertFalse(matrix_request(original,'react',dict(body,key='👍',visibleMetadata=False)))
        self.assertFalse(matrix_request(original,'read',body))
        chat=Conversation();grant=dict(original,token='first')
        chat.check('subscribe',grant,dict(room=body['room']))
        chat.observe('subscribe',dict(cursor={'since':'first'}))
        with self.assertRaises(PermissionError):chat.check('poll',grant,dict(room=body['room'],cursor={'since':'other'}))
        chat.observe('poll',dict(events=[dict(event=body['event'],text=body['expected'])]))
        chat.check('reply',grant,reply)
        for changes in [dict(peer=dict(original['peer'],curve='c'*43)),dict(device='B'*16),dict(key='x'*43),dict(token='other')]:
            with self.assertRaises(PermissionError):chat.check('reply',dict(grant,**changes),reply)
        for changes in [dict(room='!other'),dict(event='$other'),dict(expected='changed')]:
            with self.assertRaises(PermissionError):chat.check('react',grant,dict(body,**changes))
        with self.assertRaises(PermissionError):chat.check('read',grant,body)
        chat.check('read',dict(grant,token='new'),body)

    def test_restored_assignment_requires_original_read_before_new_grant(self):
        from ovmf_test import diagnostics
        from unittest.mock import Mock
        import site_recovery_test_support as recovery
        from ca_custody import digest,encode
        from uuid import uuid4
        image=ROOT/'image'
        driver=runpy.run_path(str(image/'test-assurance-ovmf.py'));launch=driver['run']
        observer=runpy.run_path(str(image/'tests/assurance-assignment.py'))
        case='returning-assignment';options=dict(mode='direct',journey=case,disruptive=True,restore_store=ROOT)
        for change in (dict(scheduled=True),dict(disruptive=False),dict(probe_fence=True),dict(reboot=True),dict(mode='sso')):
            with self.assertRaises(RuntimeError):launch(None,None,None,**(options|change))
        site,boot=str(uuid4()),str(uuid4())
        record=dict(site=site,journey='donetick.read-assignment')
        row=dict(boot=boot,assessment=str(uuid4()))
        body=dict(actorsSha256=digest(encode(record)),completions=[row])
        history=encode(dict(siteSha256=digest((site+'\n').encode()),bootSha256=digest((boot+'\n').encode()),
                            report=dict(checks={record['journey']:'passed'})))
        cut=observer['witness'](record,body,history,boot)
        initial='P0_CA_BOOT_READ initial '+cut
        pins=driver['task_cut'](initial,'initial')
        next_pins=[pins[0],*(''+c*64 for c in 'def')]
        for i in range(4):
            changed=next_pins.copy();changed[i]=pins[i] if i else '2'*64
            with self.assertRaises(RuntimeError):driver['task_cut']('P0_CA_BOOT_READ returning '+' '.join(changed),'returning',pins)
        def fake(cmd,**kwargs):
            if 'policy' in cmd:Path(cmd[-1]).write_bytes(b'fixture')
        events=[]
        def observe(*args,**kw):
            creds=kw['public_credentials'];phase=kw['observer_args'][1];events.append(phase)
            diagnostics('services',kw['observer'],independent=True,observer_args=kw['observer_args'],
                        public_credentials=creds,import_credentials=kw['import_credentials'])
            if phase=='initial':
                self.assertEqual(creds['p0-ca-task-cut'],b'prepare');return initial
            self.assertNotIn('p0-commission-v1',creds);self.assertNotIn('p0-ca-disposable',creds)
            self.assertEqual(creds['p0-ca-task-cut'],cut.encode());self.assertEqual(args[2],restored_disk)
            return 'P0_CA_BOOT_READ returning '+' '.join(next_pins)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);restored_disk=root/'restored.raw'
            with (patch('subprocess.run',side_effect=fake),patch.dict(launch.__globals__,digest=lambda _:'pin',boot=observe),
                  patch.multiple(recovery,fsck=lambda _:events.append('fsck'),file_identity=lambda _:'stopped',
                    recovery_store=lambda *_:root,site_disk_uuid=lambda _:site,provision_recovery=lambda *_:'binding',
                    cold_copy=lambda *a,**k:(restored_disk,'stopped',events.append('copy')))):
                launch(None,'pin',root,**options)
            self.assertEqual(events,['initial','fsck','copy','returning','fsck'])
            claims=root/'ca-claims';claims.mkdir();key=record['journey']
            pin=claims/(key+'.actors');receipt=claims/(key+'.reads');durable=root/'ca-history.jsonl'
            pin.write_bytes(encode(record));receipt.write_bytes(encode(body));durable.write_bytes(history)
            returning=observer['restored'];grant=Mock();assess=Mock()
            with (patch.dict(returning.__globals__,SITE=root,GRANTS=root/'grants',credentials=grant,assess=assess,
                             read_private=lambda p,n:(p.read_bytes(),None)),patch.object(observer['task'],'observe',return_value='original')):
                for path,value in [(pin,encode(dict(record,site=str(uuid4())))),(durable,history+b'\n'),
                                   (receipt,encode(dict(body,completions=[dict(row,assessment=str(uuid4()))])) )]:
                    original=path.read_bytes();path.write_bytes(value)
                    with self.assertRaises(AssertionError):returning(cut,root/'new')
                    path.write_bytes(original)
                (claims/'unresolved').touch()
                with self.assertRaises(AssertionError):returning(cut,root/'new')
                (claims/'unresolved').unlink();grant.assert_not_called();assess.assert_not_called()
                returning(cut,root/'new');grant.assert_called_once();assess.assert_called_once()
                self.assertEqual(assess.call_args.kwargs,dict(prior=([row],history)))

    def test_returning_probe_rejects_stale_grants_and_torn_publications(self):
        from ovmf_test import diagnostics
        image=ROOT/'image'
        driver=runpy.run_path(str(image/'test-assurance-ovmf.py'))
        observer=runpy.run_path(str(image/'tests/assurance-fence.py'))
        launch=driver['run']
        for case,(key,suffix,keep) in observer['CASES'].items():
            options=dict(mode='direct',journey=case,disruptive=True,probe_fence=True)
            for override in (dict(disruptive=False),dict(mode='sso'),dict(scheduled=True),dict(reboot=True),dict(journey='integrated')):
                with self.assertRaisesRegex(RuntimeError,'fence probe requires'):launch(None,None,None,**(options|override))
            def observe(*args,**kwargs):
                self.assertEqual(kwargs['observer_args'],('journey','fence'))
                self.assertEqual(args[4],'P0_CA_FENCE verified')
                creds=kwargs['public_credentials']
                self.assertEqual(creds['p0-ca-disruptive'],case.encode())
                self.assertEqual(creds['p0-ca-fence-observer'],(image/'tests/assurance-fence.py').read_bytes())
                diagnostics('services',kwargs['observer'],independent=True,observer_args=kwargs['observer_args'],
                            public_credentials=creds,import_credentials=kwargs['import_credentials'])
                return driver['project']('[ 3.45] p0-cold-observer[52]: '+marker)
            def fake(cmd,**kwargs):
                if 'policy' in cmd:Path(cmd[-1]).write_bytes(b'fixture')
            with (tempfile.TemporaryDirectory() as tmp,patch('subprocess.run',side_effect=fake),
                  patch.dict(launch.__globals__,digest=lambda _:'pin',boot=observe)):
                marker='P0_CA_VERIFIED passed'
                with self.assertRaisesRegex(RuntimeError,'missing independent'):launch(None,'pin',Path(tmp),**options)
                marker='P0_CA_FENCE verified'
                launch(None,'pin',Path(tmp),**options)
            for fault in ('stale','lost','substitute','extra','metrics','grant','missing','unavailable','extra-credit',None):
                with tempfile.TemporaryDirectory() as tmp:
                    root=Path(tmp);site=root/'site';run=root/'run';claims=site/'ca-claims'
                    for path in (run/'p0-metrics',root/'usr/libexec/p0',claims):path.mkdir(parents=True)
                    (root/'usr/libexec/p0/vm-metrics').touch();(run/'p0-ca.lock').touch()
                    for ext in keep:
                        pin=claims/(key+ext);pin.write_bytes(b'original');pin.chmod(0o400)
                    states=[];pending=claims/(key+suffix)
                    def assess():
                        state=('passed','blocked','unknown')[len(states)]
                        if state=='unknown':
                            self.assertEqual(pending.read_bytes(),b'{')
                            if fault=='lost':pending.unlink()
                            if fault=='grant':(run/'p0-ca-grants').mkdir()
                            if fault=='extra':(claims/'extra').touch()
                            if fault=='substitute':pin.chmod(0o600);pin.write_bytes(b'changed');pin.chmod(0o400)
                            if fault=='stale':state='passed'
                        states.append(state)
                        checks={key:state,'postgres.temp-transaction':'passed','provider.postgres':'blocked'}
                        if case=='returning-assignment':
                            units=('postgres','caddy','donetick')
                            checks.update({'provider.caddy':'blocked','donetick.phone-complete':'unavailable',
                                           'donetick.complete-task':'blocked','postgres.binding-donetick':'passed'})
                        else:
                            units=('postgres','guard');checks['postgres.binding-crowdsec']='passed'
                        checks.update({'availability.p0v3-vm-'+unit:'passed' for unit in units})
                        if fault=='unavailable':checks['availability.p0v3-vm-postgres']='unavailable'
                        if fault=='extra-credit':checks['donetick.phone-complete']='passed'
                        if fault=='missing':del checks['provider.postgres']
                        result=dict(timestamp=len(states),planSha256='a'*64,checks=checks)
                        raw=json.dumps(result).encode();(run/'p0-ca.json').write_bytes(raw)
                        digest=observer['digest']
                        record=dict(siteSha256=digest(b'site'),bootSha256=digest(b'boot'),report=result)
                        with (run/'p0-ca-history.jsonl').open('ab') as out:out.write(raw+b'\n')
                        with (site/'ca-history.jsonl').open('ab') as out:out.write(json.dumps(record).encode()+b'\n')
                        if fault=='metrics':state='passed'
                        (run/'p0-metrics/assurance.prom').write_text('p0_ca_result{check="'+key+'",status="'+state+'"} 1\n')
                    assess()
                    args=case,run,site,b'boot',b'site',assess
                    if fault:
                        with self.assertRaises(AssertionError):observer['probe'](*args)
                    else:
                        observer['probe'](*args)
                        self.assertEqual(states,['passed','blocked','unknown'])
                        self.assertEqual(pending.read_bytes(),b'{')

    def test_sibling_issuer_cycle_needs_fresh_keys_cut_and_unexpired_withdrawal(self):
        from contextlib import contextmanager,ExitStack,redirect_stdout
        import io,os,time,uuid
        import lane_admission as admission,sibling_device
        launcher=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))
        for options in [dict(cycle=True),dict(cycle=True,disruptive=True,agent=True),
                        dict(cycle=True,disruptive=True,mfa=True),dict(cycle=True,disruptive=True,matrix_reboot=True)]:
            with self.assertRaises(RuntimeError):launcher['exercise'](None,None,None,None,None,**options)
        original=str(uuid.uuid4()).encode()
        for fault in ('consent','short','lost','expired','replaced','incomplete',None):
            stages=[];phases=[];commands=[];keys=[];output=io.StringIO()
            @contextmanager
            def session(stage,*,cycle):
                self.assertTrue(cycle)
                def issue(home,phase):
                    phases.append(phase)
                    self.assertFalse((home/'disposable-ca').exists())
                    for name in ('caowner','capeer'):
                        key=(home/name).read_bytes()
                        self.assertNotIn(key,keys);keys.append(key)
                    return int(time.time())+(55 if fault=='short' else 240)
                yield issue
            def client(cmd,*,env,timeout,**kwargs):
                self.assertTrue(60<=timeout<=238)
                commands.append(cmd[-1]);home=Path(env['HOME'])
                if cmd[-1]=='cycle':
                    self.assertFalse((home/'lane.id').exists())
                    (home/'lane.id').write_bytes(original);(home/'lane.id').chmod(0o600)
                    if fault=='lost':raise TimeoutError
                else:
                    self.assertEqual((home/'lane.id').read_bytes(),original)
                    if fault=='replaced':(home/'lane.id').write_bytes(str(uuid.uuid4()).encode())
                    if fault=='expired':clock.return_value+=241
                (home/'phase').write_bytes(b'withdraw' if fault=='incomplete' else b'complete')
                (home/'phase').chmod(0o600)
                return subprocess.CompletedProcess([],0)
            run=subprocess.run
            def unpack(cmd,**kwargs):
                if cmd[0]=='tar':
                    self.assertEqual(cmd[5:],['known','excluded','excluded-cert.pub'])
                    return subprocess.CompletedProcess([],0)
                return run(cmd,**kwargs)
            with ExitStack() as stack:
                stack.enter_context(redirect_stdout(output))
                stack.enter_context(patch.object(admission,'issuer_session',session))
                stack.enter_context(patch.object(fresh.Local,'client_uid',return_value=os.getuid()))
                stack.enter_context(patch.object(fresh,'launch',client))
                stack.enter_context(patch.object(admission.sp,'run',side_effect=unpack))
                stack.enter_context(patch.object(admission.sp,'check_output',return_value=b'no' if fault=='consent' else b'workplace.issuer-cycle:two-boots-once\n'))
                clock=stack.enter_context(patch.object(time,'time',return_value=time.time()))
                cut=stack.enter_context(patch.object(sibling_device,'wait_transition'))
                if fault:
                    with self.assertRaises((RuntimeError,PermissionError,TimeoutError)):admission.cycle(stages.append,None)
                else:
                    admission.cycle(stages.append,None)
                    self.assertEqual(stages[-1],'complete')
                if fault in ('expired','replaced',None):
                    self.assertEqual(commands,['cycle','cycle-return']);self.assertEqual(phases,['install','restart'])
                    self.assertEqual(output.getvalue(),'P0-CYCLE parked\n');cut.assert_called_once()
                else:
                    self.assertEqual(commands,[] if fault in ('consent','short') else ['cycle'])
                    self.assertEqual(output.getvalue(),'');cut.assert_not_called()
                if fault=='incomplete':self.assertEqual(stages[-1],'withdraw')

    def test_sibling_matrix_cut_requires_shutdown_and_original_device(self):
        import threading,uuid,base64
        import sibling_device as device
        from workplace_plan import MATRIX_REBOOT,MATRIX_RESTORE,sibling_site
        launcher=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))
        diagnostic=launcher['diagnostic']
        for kwargs in [dict(matrix_restore=Path('/tmp')),dict(matrix_restore=Path('/tmp'),matrix_reboot=True,disruptive=True),
                       dict(matrix_reboot=True),dict(native=MATRIX_REBOOT,disruptive=True),
                       dict(matrix_reboot=True,disruptive=True,private_native=True)]:
            with self.assertRaises(RuntimeError):launcher['exercise'](None,None,None,None,None,**kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp)
            creds=launcher['commission'](MATRIX_REBOOT,home)
            self.assertFalse(sibling_site('matrix',creds))
            (home/'cold').mkdir()
            restore=launcher['commission'](MATRIX_RESTORE,home/'cold')
            self.assertFalse(sibling_site(MATRIX_RESTORE,creds))
            self.assertFalse(sibling_site(MATRIX_REBOOT,restore))
            self.assertTrue(sibling_site(MATRIX_RESTORE,restore))
            for key in creds:self.assertFalse(sibling_site(MATRIX_REBOOT,dict(creds,**{key:creds[key]+b'!'})))
            args=diagnostic.retained_args()
            source,=[base64.b64decode(row.split('workplace-retained=')[1]) for row in args if 'binary:workplace-retained=' in row]
            self.assertIn(b'immutable=1',source);self.assertNotIn(b'--prepare',source)
            compile(source,'returning device','exec')
            with self.assertRaises(ValueError):diagnostic.boot(None,'install',retained=True,sibling=lambda:None)
            peer=dict(user='@chatalice:matrix.p0.home.arpa',id='ALICE',signing='a'*43,curve='b'*43)
            info=dict(password='k'*43,device='A'*16,peer=peer,room='!private:matrix.p0.home.arpa',digest='e'*64)
            content=dict(algorithm='m.megolm.v1.aes-sha2',device_id=peer['id'],sender_key=peer['curve'],
                         session_id='c'*43,ciphertext='d'*128)
            event=dict(type='m.room.encrypted',sender=peer['user'],room_id=info['room'],content=content)
            payload=dict(expected=info,event=event)
            record=dict(actor='caowner',lane=str(uuid.uuid4()),payload=payload)
            raw=json.dumps(record).encode();self.assertEqual(device.decode(raw),record)
            for change in [dict(actor='capeer'),dict(token='access'),dict(payload=dict(payload,expected=dict(info,token='new'))),
                           dict(payload=dict(payload,event=dict(event,room_id='!changed'))),
                           dict(payload=dict(payload,event=dict(event,content=dict(content,sender_key='x'*43))))]:
                with self.assertRaises(PermissionError):device.decode(json.dumps(dict(record,**change)).encode())
            (home/'original').write_bytes(raw)
            with patch.object(device.time,'sleep'):
                device.wait_transition(iter([True,False,True]).__next__,device.time.monotonic()+1)
                with self.assertRaises(TimeoutError):device.wait_transition(lambda:True,0)
            for fault in ('lost','unexpected',None):
                replies=[b'assurance\texited\n',('assurance '+record['lane']+'\n').encode(),b'']
                replies.append(TimeoutError() if fault=='lost' else b'wrong' if fault else b'e'*64+b'\n')
                replies.extend([b'p0-lane-assurance\n']*2+[b''])
                with patch.object(device.sp,'check_output',side_effect=replies) as calls:
                    if fault:
                        with self.assertRaises((TimeoutError,RuntimeError)):device.return_client(home)
                        self.assertFalse((home/'verified').exists());self.assertEqual(calls.call_count,4)
                    else:
                        device.return_client(home);self.assertEqual(calls.call_count,7)
                        self.assertEqual((home/'verified').read_bytes(),b'e'*64+b'\n')
                    self.assertEqual(json.loads(calls.call_args_list[3].kwargs['input']),payload)
                    self.assertNotIn(info['password'],str([c.args for c in calls.call_args_list]))
        for fault in ('early','duplicate','missing','restore',None):
            phases=[];second=threading.Event()
            restoring=fault=='restore'
            marker='P0-RESTORE parked' if restoring else 'P0-DEVICE parked'
            def boot(image,phase,*,sibling,**kwargs):
                if phase=='restart':
                    self.assertEqual(phases,['install','stopped']);self.assertTrue(kwargs['retained'])
                    self.assertEqual(kwargs.get('restored',False),restoring);second.set()
                phases.append(phase);sibling();phases.append('stopped')
            def services(observe):
                if fault=='early':observe('P0-SIBLING passed')
                if fault=='missing':return
                self.assertIsNone(observe('P0-DEVICE parked extra'))
                if restoring:self.assertIsNone(observe('P0-DEVICE parked'))
                self.assertEqual(observe(marker),marker)
                if fault=='duplicate':observe('P0-DEVICE parked')
                self.assertTrue(second.wait(3))
            with patch.object(diagnostic,'boot',side_effect=boot):
                if restoring:
                    import contextlib,site_recovery_test_support as support
                    with tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp):
                        source=Path.cwd()/'work.raw';source.write_bytes(b'original')
                        def copy(root,path,timeout,*,expected_cut,recovery,compress,workplace,advance):
                            self.assertIsNone(advance)  # Standalone, no campaign relay.
                            self.assertEqual(phases,['install','stopped'])
                            self.assertEqual(path,source);self.assertTrue(compress and workplace)
                            self.assertEqual(recovery,'original binding')
                            return root/'restored.raw',*expected_cut
                        with patch.object(support,'cold_copy',side_effect=copy),patch.object(launcher['shutil'],'copyfile'):
                            launcher['returning_device'](None,None,services,recovery='original binding')
                elif fault:
                    with self.assertRaises(RuntimeError):launcher['returning_device'](None,None,services)
                else:
                    launcher['returning_device'](None,None,services)
                    self.assertEqual(phases,['install','stopped','restart','stopped'])

    def test_issued_cold_lanes_are_not_created_again_under_search_authority(self):
        import contextlib,uuid
        import sibling_native as native,sibling_client,paired_search
        from workplace_plan import LANE_SETUP,SEARCH
        accounts=('caowner','capeer')
        pins=[dict(name=name,uid=i,issuer='https://localhost:18443/realms/workplace',sub=str(uuid.uuid4()),
                   enabled=name!='excluded') for i,name in enumerate((*accounts,'excluded'),10000)]
        ids={name:str(uuid.uuid4()) for name in accounts}
        with (tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp),patch.object(sibling_client,'ISSUED',None),
              patch.object(native.sp,'check_output') as ssh,patch('sibling_pair.paired') as paired):
            home=Path(tmp);(home/'pins.json').write_text(json.dumps(pins));(home/'anchors.pem').write_text('trust')
            replies=[out for name in accounts for out in (b'',('assurance '+ids[name]+'\n').encode(),b'')]
            ssh.side_effect=replies
            with self.assertRaises(PermissionError):native.client(home,LANE_SETUP,mixed=True,cycle=True)
            ssh.assert_not_called()
            def run(stage):native.client(home,stage,mixed=True,cycle=True,upstream=True)
            run(LANE_SETUP)
            self.assertEqual([c.args[0][-1] for c in ssh.call_args_list],
                             ['worklane list','worklane create-client assurance','worklane start assurance']*2)
            paired.assert_not_called();self.assertEqual((home/'phase').read_text(),'complete')
            bindings=home/'bindings.json';self.assertEqual(json.loads(bindings.read_bytes()),ids)
            ssh.reset_mock();(home/'anchors.pem').unlink();(home/'phase').unlink()
            (home/'edge-ca.pem').write_text('edge');paired_search.admit_search(home,lambda:260)
            run(SEARCH);paired.assert_called_once();self.assertEqual(paired.call_args.args[3],ids)
            self.assertTrue(callable(paired.call_args.kwargs['budget']))
            bindings.unlink();paired.reset_mock()
            with self.assertRaises(FileNotFoundError):run(SEARCH)
            paired.assert_not_called();ssh.assert_not_called()

    def test_private_cycle_requires_two_ordered_cuts_and_fresh_authority(self):
        import threading
        import sibling_private as private
        from workplace_plan import PRIVATE_CYCLE,PRIVATE_NATIVE,sibling_site
        launcher=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))
        for kwargs in [dict(private_cycle=True),dict(private_cycle=True,disruptive=True,cycle=True),
                       dict(private_native=True,private_cycle=True,disruptive=True)]:
            with self.assertRaises(RuntimeError):launcher['exercise'](None,None,None,None,None,**kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            creds=launcher['commission'](PRIVATE_CYCLE,Path(tmp))
            self.assertTrue(sibling_site(PRIVATE_CYCLE,creds))
            self.assertFalse(sibling_site(PRIVATE_NATIVE,creds))
            self.assertFalse(sibling_site(PRIVATE_CYCLE,{**creds,'p0-ca-search':b'no'}))
        with patch.object(private.time,'time',side_effect=[100,101,99]),patch.object(private.time,'monotonic',side_effect=[1,5,6]):
            check=private.slot(300);self.assertEqual(check(),194)
            with self.assertRaises(PermissionError):check()
        with patch.object(private.time,'time',return_value=100),patch.object(private.time,'monotonic',side_effect=[1,201]):
            check=private.slot(300)
            with self.assertRaises(PermissionError):check()
        for fault in ('early','reversed','duplicate','missing',None):
            go=[threading.Event() for _ in range(3)];boots=[]
            def boot(image,phase,*,peer,sibling,**options):
                boots.append((phase,options));go[len(boots)-1].set();sibling()
            def session(observe):
                if fault=='early':return observe('P0-SIBLING passed')
                if fault=='reversed':return observe('P0-CYCLE parked')
                if fault=='missing':return
                observe('P0-DEVICE parked')
                if fault=='duplicate':return observe('P0-DEVICE parked')
                self.assertTrue(go[1].wait(3));observe('P0-CYCLE parked')
                self.assertTrue(go[2].wait(3))
                for _ in range(100):
                    try:return observe('P0-SIBLING passed')
                    except RuntimeError:threading.Event().wait(.005)
                self.fail('return not admitted')
            with patch.object(launcher['diagnostic'],'boot',boot):
                if fault:
                    with self.assertRaises(RuntimeError):launcher['private_boots'](None,None,session)
                else:
                    launcher['private_boots'](None,None,session)
                    self.assertEqual(boots,[('install',dict(sibling_app=PRIVATE_NATIVE,private_cycle=True)),
                        ('restart',dict(retained=True,private_cycle=True)),('restart',dict(issued=True,private_cycle=True))])

    def test_private_sibling_requires_authority_and_original_shared_handoffs(self):
        from contextlib import contextmanager,ExitStack
        import os,uuid
        from types import SimpleNamespace
        import sibling_native,sibling_group as group,lane_cycle
        from workplace_plan import PRIVATE_NATIVE,LANE_FIXTURES,MIXED_MODES,sibling_site,native_order,HANDOFFS
        from sibling_client import anchors,permitted
        launcher=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))
        for kwargs in [dict(private_native=True),dict(disruptive=True),dict(native=PRIVATE_NATIVE),
                       dict(private_native=True,disruptive=True,agent=True)]:
            with self.assertRaises(RuntimeError):launcher['exercise'](None,None,None,None,None,**kwargs)
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);site=root/'site';folder=root/'public';run=root/'run'
            for directory in (site,folder,run):directory.mkdir(mode=0o700)
            credentials=launcher['commission'](PRIVATE_NATIVE,root)
            for key,raw in credentials.items():
                self.assertFalse(sibling_site(PRIVATE_NATIVE,credentials|{key:raw+b'!'}))
                (folder/key).write_bytes(raw)
            self.assertFalse(sibling_site(PRIVATE_NATIVE,credentials|{'p0-ca-search':b'yes'}))
            (site/'commission.policy').write_bytes(credentials['p0-commission-v1'])
            modes={key:'direct' if mode in MIXED_MODES else 'sso'
                   for mode,(_,key) in LANE_FIXTURES.items() if mode!='search'}
            fixtures=[dict(id=key,auth=auth,client='web') for key,auth in modes.items()]
            plan=root/'plan';plan.write_text(json.dumps(dict(functional=lane_cycle.requirements('integrated')+fixtures)))
            self.assertEqual(group.authority(folder,site,plan.read_bytes()),credentials)
            (folder/'p0-ca-search').touch()
            with self.assertRaises(PermissionError):group.authority(folder,site,plan.read_bytes())
            (folder/'p0-ca-search').unlink()
            ca='-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
            self.assertEqual(anchors(ca*5),[ca]*5)
            for bad in (ca*4,ca*6,ca*5+'trailing'):
                with self.assertRaises(PermissionError):anchors(bad)
            self.assertTrue(permitted('sogo',dict(username='postwriter'),['contacts'],None,'caowner',mixed=True))
            self.assertFalse(permitted('sogo',dict(username='alice'),['contacts'],None,'caowner',mixed=True))
            self.assertFalse(permitted('sogo',dict(username='postwriter'),['contacts'],None,'caowner'))
            for name in ('inputs/identity-ca.pem','inputs/sogo-ca.pem','inputs/seafile-ca.pem','inputs/mail-ca.pem',
                         'inputs/finance-ingress-ca.pem','volumes/caddy-data/caddy/pki/authorities/local/root.crt'):
                path=site/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(ca)
            ids=dict(caowner=str(uuid.uuid4()),capeer=str(uuid.uuid4()))
            with self.assertRaises(PermissionError):group.read_lanes(json.dumps(dict(ids,capeer=ids['caowner'])))
            login=b'login=labowner\ninitial-password='+b'c'*64+b'\n'
            owner=json.dumps(dict(password='p'*32,secret='ABCD '*6,lastCode='123456')).encode()
            def keys(dest):
                for name in ('caowner','capeer','caowner-cert.pub','capeer-cert.pub','known'):(dest/name).touch()
            @contextmanager
            def handoff(index,suite,**opts):
                home=root/str(index);home.mkdir(exist_ok=False)
                name=HANDOFFS[index-1] if index else 'searxng'
                self.assertEqual(suite,group.sibling_suite(name))
                if name=='planka' or name in group.ISSUER_RETURN:
                    (home/'owner-issuer').write_bytes(login);(home/'owner-mailbox').touch()
                yield dict(PW_SITE=str(home))
                closed.append(name)
            def launch(cmd,*,env,**kw):
                home=Path(env['PW_SITE']);name=cmd[3];called.append(name)
                if cmd[-1] in ('private-cycle','integrated-cycle'):
                    self.assertEqual(kw['timeout'],245 if name=='searxng' else 120)
                    self.assertTrue((home/'pins.json').is_file())
                    if name=='matrix':
                        (home/'original').write_bytes(b'encrypted');(home/'original').chmod(0o600)
                if name=='planka':
                    (home/'owner-return').write_bytes(owner);(home/'owner-return').chmod(0o600)
                if name=='lane-setup':
                    self.assertEqual(set(home.iterdir()),{home/s for s in ('known','caowner','capeer','caowner-cert.pub',
                        'capeer-cert.pub','pins.json','anchors.pem')})
                    self.assertFalse(brokers)
                if name==('lane-setup' if cmd[-1]=='integrated-cycle' else 'planka'):
                    self.assertTrue((home/'anchors.pem').is_file())
                    (home/'bindings.json').write_text(json.dumps(ids))
                else:self.assertEqual(group.read_lanes((home/'bindings.json').read_bytes()),ids)
                if name in group.ISSUER_RETURN:
                    self.assertEqual((home/'owner-issuer').read_bytes(),owner)
                    self.assertFalse((home/'owner-mailbox').exists())
                (home/'bindings.json').chmod(0o600)
                (home/'phase').write_bytes(b'checkpoint' if name==failure else b'complete');(home/'phase').chmod(0o600)
                return SimpleNamespace(returncode=int(name==failure))
            @contextmanager
            def channel(*args):
                lines=iter([b'FULL-READY',b'FULL-WORKPLACE-END'])
                yield SimpleNamespace(line=lambda _:next(lines),pending=b'',ack=acks.append,client_uid=os.getuid,
                                      handoff=handoff,origin_profile='scoped-arpa')
            stack.enter_context(patch.dict(os.environ,CREDENTIALS_DIRECTORY=str(folder)))
            stack.enter_context(patch.object(group,'SITE',site))
            stack.enter_context(patch.object(group,'certificates',side_effect=keys))
            for name in ('database_probe.probe','paired_board.verify_services','task_case.verify','mas_case.verify',
                         'forgejo_case.prepare','forgejo_case.verify'):
                stack.enter_context(patch(name,return_value=None))
            stack.enter_context(patch.multiple(fresh,channel=channel,launch=launch,RUN=run,PLAN=plan))
            stack.enter_context(patch.object(sibling_native,'root_ca',return_value=ca))
            for failure in ('stalwart',None):
                called=[];closed=[];acks=[]
                if failure:
                    stages=[]
                    with self.assertRaises(RuntimeError):group.exercise(stages.append)
                    self.assertEqual(stages[-1],'checkpoint-stalwart')
                    project=runpy.run_path(str(ROOT/'image/test-sibling-ovmf.py'))['project']
                    marker='P0-SIBLING failed '+stages[-1]
                    self.assertEqual(project(marker),marker)
                    self.assertIsNone(project(marker+' private'))
                    self.assertEqual(called,list(HANDOFFS[:6]));self.assertEqual(closed,called[:-1]);self.assertEqual(acks,[b'start\n'])
                else:
                    group.exercise(lambda _:None)
                    self.assertEqual(called,list(HANDOFFS));self.assertEqual(closed,called);self.assertEqual(acks,[b'start\n',b'done\n'])
                report=json.loads((run/'native.json').read_bytes())
                self.assertEqual(report['complete'],not failure)
                self.assertEqual(len(report['checks']),len(native_order('private')))
                self.assertEqual(sum(v=='passed' for v in report['checks'].values()),5 if failure else 14)
                for i in range(len(called)):(root/str(i+1)).rename(root/('used-'+str(failure)+'-'+str(i)))

            import sibling_private
            from workplace_plan import PRIVATE_CYCLE,sibling_authority
            (folder/'p0-ca-sibling').write_bytes(sibling_authority(PRIVATE_CYCLE))
            with self.assertRaises(PermissionError):group.authority(folder,site,plan.read_bytes())
            called=[];closed=[];acks=[];issued=[]
            def ticket(slot,app):
                issued.append(app);keys(slot);(slot/'pins.json').touch()
                return lambda:245 if app=='searxng' else 120
            with patch('sibling_device.decode',return_value={'lane':ids['caowner']}):
                self.assertEqual(group.exercise(lambda _:None,ticket=ticket),b'encrypted')
            self.assertEqual(issued,list(HANDOFFS));self.assertEqual(issued,closed)
            raw=(run/'native.json').read_bytes()
            self.assertEqual(len(sibling_private.native_report(raw,plan.read_bytes(),PRIVATE_CYCLE)),14)
            with self.assertRaises(PermissionError):sibling_private.native_report(raw,plan.read_bytes(),PRIVATE_NATIVE)
            from workplace_plan import INTEGRATED_CYCLE
            for i in range(1,len(called)+1):(root/str(i)).rename(root/('private-'+str(i)))
            dest=root/'integrated';dest.mkdir()
            for key,data in launcher['commission'](INTEGRATED_CYCLE,dest).items():(folder/key).write_bytes(data)
            with self.assertRaises(PermissionError):group.authority(folder,site,plan.read_bytes(),INTEGRATED_CYCLE)
            called=[];closed=[];acks=[];issued=[];brokers=[]
            @contextmanager
            def broker(path):
                brokers.append(path);yield
                if failure:raise AssertionError('broker exit masked failed client')
            exists=os.path.lexists
            with (patch('sibling_device.decode',return_value={'lane':ids['caowner']}),
                  patch('search_case.broker',broker),patch('search_case.approved',return_value=True),
                  patch('search_case.COUNTERS',plan),patch('search_case.close_link',return_value=plan.read_bytes()) as close,
                  patch('os.path.lexists',side_effect=lambda p:str(p)=='/dev/virtio-ports/net.p0.search' or exists(p))):
                failure='lane-setup';stages=[]
                with self.assertRaisesRegex(RuntimeError,'native handoff incomplete'):
                    group.exercise(stages.append,ticket=ticket,upstream=True)
                self.assertEqual(called,issued);self.assertEqual(issued,['lane-setup'])
                self.assertFalse(brokers or closed);close.assert_not_called()
                self.assertEqual(stages[-1],'checkpoint-lane-setup')
                called=[];issued=[];acks=[];failure='searxng';stages=[]
                with self.assertRaisesRegex(RuntimeError,'native handoff incomplete'):
                    group.exercise(stages.append,ticket=ticket,upstream=True)
                self.assertEqual(stages[-1],'checkpoint-searxng');close.assert_not_called()
                self.assertEqual(called,issued);self.assertEqual(called,['lane-setup','searxng'])
                (root/'0').rename(root/'incomplete-search')
                called=[];closed=[];acks=[];issued=[];brokers=[];failure=None
                for stage in ('search-budget','search-budget-client','search-broker'):
                    message='P0-SIBLING failed '+stage
                    self.assertEqual(launcher['project'](message),message)
                    self.assertIsNone(launcher['project'](message+' unexpected'))
                self.assertEqual(group.exercise(lambda _:None,ticket=ticket,upstream=True),b'encrypted')
            close.assert_called_once_with()
            self.assertEqual(brokers,[root/'0']);self.assertEqual(issued,['lane-setup','searxng',*HANDOFFS])
            self.assertEqual(issued[1:],closed);self.assertEqual(issued,called)
            raw=(run/'native.json').read_bytes()
            self.assertEqual(len(sibling_private.native_report(raw,plan.read_bytes(),INTEGRATED_CYCLE)),15)
            with self.assertRaises(PermissionError):sibling_private.native_report(raw,plan.read_bytes(),PRIVATE_CYCLE)

    def test_paired_lanes_preserve_distinct_users_and_stop_on_lost_ack(self):
        from sibling_pair import Pair,mail
        from sibling_native import network
        from sibling_client import board
        import uuid
        from unittest.mock import Mock
        ca='-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
        lanes={user:str(uuid.uuid4()) for user in ('caowner','capeer')}
        with tempfile.TemporaryDirectory() as tmp,patch.object(subprocess,'run') as run:
            network('private','sogo')
            ordinary=run.call_args.kwargs['input']
            self.assertIn(b'dport 443',ordinary);self.assertNotIn(b'2465',ordinary)
            network('private','stalwart')
            rules=run.call_args.kwargs['input']
            self.assertIn(b'dport { 2465, 2993 }',rules);self.assertNotIn(b'port 443',rules)
            self.assertIn(b'policy drop',rules)
            home=Path(tmp)
            with self.assertRaises(PermissionError):Pair('stalwart',home,dict.fromkeys(lanes,lanes['caowner']),ca,Mock())
            for role,name,char in [('owner','alice','a'),('reader','bob','b')]:
                (home/(role+'-native')).write_text(f'login={name}\ninitial-password={char*64}\n')
            sent=[]
            def lost(folder,user,item):
                sent.append((user,item['args']))
                if len(sent)==1:return {'result':{'messages':0,'unseen':0}}
                raise TimeoutError
            pair=Pair('stalwart',home,lanes,ca,lost)
            with self.assertRaises(TimeoutError):mail(pair)
            with self.assertRaises(PermissionError):mail(pair)
            self.assertEqual(sent,[('capeer',['inbox']),('caowner',['send'])])
            self.assertFalse((home/'envelope-result').exists())
            send=Mock(return_value={'result':{'item':{'id':'11'}}})
            pair=Pair('planka',home,lanes,ca,send)
            user=pair.bindings['research']
            def request(card='11',**changes):
                return pair.request('board-test',name='research',**dict(user,**changes),account='1',token='test',args=['show',card])
            with self.assertRaises(PermissionError):request(lane=lanes['capeer'])
            request()
            with self.assertRaises(PermissionError):request('12')
            self.assertEqual(send.call_count,1)
            with patch('sibling_client.invoke',side_effect=[{'result':{'item':{'id':'1'}}},
                    {'result':{'item':{'id':'11'},'included':{'cardMemberships':[]}}}]) as call:
                with self.assertRaises(PermissionError):board({}, {}, ['move','11','22','--position','65536'],'1')
                self.assertEqual(call.call_count,2)

    def test_staged_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            runpy.run_path(str(ROOT/'image/pack-ca.py'))['stage'](dest)
            import hashlib
            from plan import runner_manifest, digest
            manifest=runner_manifest()
            self.assertEqual((dest/'runner.sha256').read_text(),digest(manifest)+'\n')
            refs=json.loads((dest/'release/p0-canonical-full.json').read_bytes())['fragments']
            for name in ('image/build-profile.sh','image/commission-policy.py','image/qbt_notice.py',
                         *(f'graph/resources/fragments/{ref}/fragment.yaml' for ref in refs)):
                self.assertEqual(manifest[name],hashlib.sha256((ROOT/name).read_bytes()).hexdigest())
                self.assertFalse((dest/name).exists())
            for name in ('release/p0-canonical-full.json','graph/resources/fragments/guest-auth-catalog.json',
                         'qualification/package-lock.json','qualification/journey_core/guest.sh'):
                self.assertTrue((dest/name).is_file())
            for path in dest.rglob('*'):
                if path.is_file() and path!=dest/'runner.sha256':
                    self.assertEqual(manifest[str(path.relative_to(dest))],hashlib.sha256(path.read_bytes()).hexdigest())
            subprocess.run([sys.executable,'-IB','-c',
                'import runpy,sys;runpy.run_path(sys.argv[1]);import lane_link,lane_group,diagnostic,paired_board,principals,review,native,paired_native,delivery,commission_reads,private_corpus,decision_case,task_case;assert task_case.COMPLETION.is_file()',
                dest/'qualification/journey_core/lane_cycle.py'],check=True)
            core = dest/'qualification/journey_core'
            for name in ('android_template.py','android_provision.py','phone-tab.cjs','tab-security.cjs','tab-stages.json'):
                self.assertEqual((core/name).read_bytes(),(ROOT/'qualification/journey_core'/name).read_bytes())
            self.assertFalse((core/'test_fresh.py').exists())
            script = '''import sys,json;sys.path.insert(0,sys.argv[1]);import fresh
import lane_cycle, diagnostic
assert lane_cycle.PHASES==('install','restart')
for row in json.load(sys.stdin):fresh.resolve(row,True)
script=fresh.HERE/'shared'
fresh.observer(script,fresh.suites(True),**fresh.CUMULATIVE)
'''
            subprocess.run([sys.executable,'-IB','-c',script,core],input=json.dumps(rows()),
                           cwd=tmp,text=True,check=True)
            observer = (core/'shared').read_text()
            self.assertEqual(observer.count(' next_case '),32)
            self.assertIn('p0-full-actor-check',observer)
            preparation = observer.split('END_PUBLIC_P0_SCOPED_OBSERVER',1)[0]
            self.assertNotIn('@DATABASE_PROBE@',preparation)
            self.assertIn('failure = probe(',preparation)
            subprocess.run(['bash','-n',core/'shared'],check=True)
            self.assertFalse(any(dest.rglob('node_modules')))

    def test_browser_receipts_are_bound_to_the_actual_client_uid(self):
        import os
        from types import SimpleNamespace
        from shared_vm import matches_receipt
        uid = os.getuid()
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp)/'kopia-receipt-id'
            expected = b'a'*32+b'\n'
            receipt.write_bytes(expected)
            receipt.chmod(0o600)
            self.assertTrue(matches_receipt(receipt,expected,uid=uid))
            self.assertFalse(matches_receipt(receipt,expected,uid=uid+1))
            with patch.object(fresh.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=uid+1)):
                self.assertEqual(fresh.Local.client_uid(None),uid+1)
            with patch.object(fresh.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=0)):
                with self.assertRaises(PermissionError): fresh.Local.client_uid(None)
            receipt.chmod(0o644)
            self.assertFalse(matches_receipt(receipt,expected,uid=uid))
            receipt.chmod(0o600)
            os.link(receipt,Path(tmp)/'alias')
            self.assertFalse(matches_receipt(receipt,expected,uid=uid))

    def test_local_channel_requires_complete_protocol(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(fresh,'RUN',Path(tmp)):
            script = Path(tmp)/'observer'
            terminal=Path(tmp)/'operators'
            bridge={'p0-qbt-bridge':(HERE/'terminal_local.py').read_bytes()}
            for path,inputs in ((script,bridge),(terminal,{})):
                with self.assertRaises(PermissionError),fresh.channel(path,inputs,terminal_only=True):self.fail()
            terminal.write_text('[[ $P0_CA_QBT_SCOPED == 1 ]] && echo FULL-COMPLETE >&3\n')
            with fresh.channel(terminal,bridge,terminal_only=True):pass
            terminal.write_text('[[ ! -v P0_CA_QBT_SCOPED ]] && echo FULL-COMPLETE >&3\n')
            with patch.dict(fresh.os.environ,P0_CA_QBT_SCOPED='1'),fresh.channel(terminal,bridge):pass
            for final,code in [('FULL-COMPLETE',0),('FULL-COMPLETE',1),('OTHER',0)]:
                script.write_text('echo FULL-CASE 0 >&3\nread -r action <&3\n'
                                  '[[ $action == run ]] || exit 2\n'
                                  f'echo {final} >&3\nexit {code}\n')
                def execute():
                    with fresh.channel(script,{}) as session:
                        session.advance(0,True)
                if code or final!='FULL-COMPLETE':
                    with self.assertRaises(RuntimeError): execute()
                else: execute()

    def test_dashboard_requires_original_commissioning_input(self):
        import hashlib, os, sibling_native
        row=next(row for row in rows('direct') if row['id']=='grafana.save-dashboard')
        with tempfile.TemporaryDirectory() as folder,patch.object(fresh,'RUN',Path(folder)), \
             patch.object(fresh,'PLAN',Path(folder,'plan')),patch.dict(os.environ,CREDENTIALS_DIRECTORY=folder), \
             patch.object(fresh,'channel',side_effect=InterruptedError) as handoff:
            fresh.PLAN.write_text(json.dumps({'functional':[row]}))
            def exercise():sibling_native.exercise('grafana',lambda stage:None)
            with self.assertRaises(FileNotFoundError):exercise()
            name='p0-commission-v1'
            policy=b'independent policy'
            Path(folder,name).write_bytes(policy)
            with self.assertRaises(PermissionError):exercise()
            handoff.assert_not_called()
            with patch.dict(sibling_native.SIBLING_POLICIES,grafana=hashlib.sha256(policy).hexdigest()):
                with self.assertRaises(InterruptedError):exercise()
            self.assertEqual(handoff.call_args.args[1][name],policy)
            self.assertIn('p0-dashboard-grants',handoff.call_args.args[1])

    def test_delivery_never_replays_lost_write(self):
        roster = rows()
        first = roster[0]['id']
        results = []
        class Session:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def ready(self): pass
        with (patch.object(fresh,'channel',return_value=Session()),patch.object(fresh,'observer'),
              patch.object(fresh,'action',side_effect=TimeoutError) as action):
            with self.assertRaises(TimeoutError):
                fresh.integrated(roster,lambda row,state:results.append((row['id'],state)),gateway={'id':fresh.GATEWAY})
            action.assert_called_once()
            self.assertEqual(results,[(first,'running')])
            with self.assertRaises(ValueError): fresh.integrated(roster[1:],None,gateway={'id':fresh.GATEWAY})

    def test_controlled_contracts_and_missing_permissions(self):
        import caddy_case,openbao_restore,opensearch_restore,lane_cycle
        providers=read(HERE/'providers.json')
        for module in (caddy_case,openbao_restore):
            self.assertEqual(module.CONTRACT['witnesses'],providers[module.PROVIDER.split('.')[1]]['checks'])
        self.assertEqual(opensearch_restore.CHECKS,providers['opensearch']['checks'])
        self.assertEqual(lane_cycle.operation('search'),'workplace.searxng.real-search')
        self.assertEqual(len(lane_cycle.LANE_FIXTURES),15)
        launch=runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['run']
        for key,kwargs in [('workplace.searxng.real-search',{'disruptive':True}),('provider.opensearch',{}),
                           ('workplace.lifecycle',{'real_search':True}),('integrated',{'scheduled':True})]:
            with self.assertRaises(RuntimeError):launch(None,None,None,journey=key,**kwargs)
        for args in (['provider.openbao','reload'],['provider.caddy','initial'],['provider.openbao','unseal']):
            with self.assertRaises(PermissionError):fresh.controlled(args)
        with patch.object(caddy_case,'target',return_value=('id','ip')), \
             patch.object(caddy_case,'observe',side_effect=['one','two']),patch.object(subprocess,'run') as run:
            with self.assertRaises(RuntimeError):caddy_case.exercise('sso',Path('crl'))
            run.assert_called_once()

    def test_database_admission_never_replays_initial_conditions(self):
        import database_probe
        with (patch.object(database_probe,'witness',return_value=True) as postgres,
              patch.object(database_probe,'valkey',return_value=True) as valkey,
              patch.object(sys,'path',list(sys.path))):
            check = runpy.run_path(str(ROOT/'image/guest/ca-database.py'))['check']
            self.assertTrue(check('valkey',ROOT))
            valkey.assert_called_once_with(ROOT)
            with patch.object(database_probe.subprocess,'run') as run:
                run.return_value.returncode = 0
                self.assertTrue(check('office-isolation',ROOT))
                source = run.call_args.kwargs['input']
                compile(source,'office','exec')
                self.assertIn(b'1142',source)
                self.assertNotIn(b'COUNT(*)',source)
                self.assertTrue(database_probe.office(ROOT))
                self.assertIn(b'COUNT(*)',run.call_args.kwargs['input'])
            for name in ['crowdsec','donetick','grafana','jupyterhub','recorder','rss']:
                self.assertTrue(check(name,ROOT))
                postgres.assert_called_with(name,ROOT)
            for name in ['office','corpus','unknown']:
                with self.assertRaises(ValueError): check(name,ROOT)
            self.assertEqual(postgres.call_count,6)

    def test_integrated_missing_phone_never_counts_as_a_pass(self):
        selected = rows()
        statuses = {}
        class Channel:
            gateway_witnesses=set(fresh.METRICS)
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def ready(self): pass
            def advance(self,index,run):
                assert not run and selected[index]['client']=='stock-android'
        with (patch.object(fresh,'channel',return_value=Channel()),patch.object(fresh,'observer'),
              patch.object(fresh,'available',side_effect=lambda case:case[1]!='stock-android'),
              patch.object(fresh,'action') as action):
            fresh.integrated(selected,lambda row,status:statuses.update({row['id']:status}),gateway={'id':fresh.GATEWAY})
            self.assertEqual(action.call_count,26)
            Channel.gateway_witnesses.clear()
            with self.assertRaisesRegex(RuntimeError,'missing cumulative gateway receipt'):
                fresh.integrated(selected,lambda *_:None,gateway={'id':fresh.GATEWAY})
        from types import SimpleNamespace
        channel=Channel()
        channel.gateway_witnesses=set(fresh.METRICS)
        channel.avd=SimpleNamespace(retired=0)
        channel.provision_phone=lambda _:None
        with (patch.object(fresh,'channel',return_value=channel),patch.object(fresh,'observer'),
              patch.object(fresh,'available',return_value=True),patch.object(fresh,'action') as run):
            def exercise():fresh.integrated(selected,lambda *_:None,gateway={'id':fresh.GATEWAY})
            with self.assertRaisesRegex(RuntimeError,'clone cleanup'):exercise()
            def complete(session,case,*_):
                if case[1]=='stock-android':session.avd.retired+=1
            run.side_effect=complete
            exercise()
            self.assertEqual(channel.avd.retired,6)
            channel.provision_phone=lambda _:setattr(channel,'avd',SimpleNamespace(retired=0))
            with self.assertRaisesRegex(RuntimeError,'clone cleanup'):exercise()
        self.assertEqual(statuses.pop(fresh.GATEWAY),'passed')
        self.assertEqual(len(statuses),32)
        self.assertEqual({r['id'] for r in selected if r['client']=='stock-android'},
                         {key for key,status in statuses.items() if status=='unavailable'})

    def test_rss_proof_requires_disabled_deployed_image(self):
        import rss_case
        self.assertEqual(rss_case.CONTRACT['witnesses'],read(HERE/'providers.json')['mastodon-rss-publisher']['checks'])
        cid,image='a'*64,'b'*64
        config=dict(mode='disabled',feeds=[])
        cmd=['-I','/usr/local/libexec/p0-rss/publisher.py','serve-disabled']
        line=f'{cid} {image} true '+json.dumps(cmd)
        with patch.object(Path,'read_bytes') as inputs,patch.object(subprocess,'check_output') as inspect, \
             patch.object(subprocess,'run') as run:
            inputs.return_value=json.dumps(config).encode()
            inspect.return_value=line
            self.assertEqual(rss_case.disabled(image),cid)
            self.assertEqual(run.call_args.args[0][-1],'health')
            for wrong in (line.replace(image,cid),line.replace('true','false'),line.replace('serve-disabled','serve')):
                inspect.return_value=wrong
                with self.assertRaises(PermissionError):rss_case.disabled(image)
            inspect.return_value=line
            for wrong in (dict(config,feeds=['feed']),dict(config,mode='private-direct')):
                inputs.return_value=json.dumps(wrong).encode()
                with self.assertRaises(PermissionError):rss_case.disabled(image)
            run.assert_called_once()
        pin=dict(journey=rss_case.KEY,publisher=image,postgres='c'*64)
        with (tempfile.TemporaryDirectory() as folder,patch.object(rss_case.custody,'SITE',Path(folder)),
              patch.object(rss_case,'scope',return_value=pin),patch.object(rss_case.time,'time',return_value=10),
              patch.object(rss_case,'disabled',return_value=cid),patch.object(rss_case,'images',return_value=(image,pin['postgres'])),
              patch.object(subprocess,'run') as smoke):
            raw=dict(binding=pin,until=611)
            self.assertEqual(rss_case.admit(json.dumps(raw)),pin)
            for wrong in (dict(raw,until=610),dict(raw,until=86411),dict(raw,binding=dict(pin,publisher=cid)),dict(raw,feeds=[])):
                with self.assertRaises(PermissionError):rss_case.admit(json.dumps(wrong))
            def fixture(cmd,**kwargs):
                self.assertEqual(cmd[-3:],[image,pin['postgres'],'a'*64])
                proof=cmd[3]/'proof';proof.mkdir()
                (proof/'rss.log').write_text('PASS: real TLS client / fixture API, 48-identity readback, closed gate, durable intent, direct-only, lost-ACK fence\n')
            smoke.side_effect=fixture
            for _ in range(2):
                rss_case.exercise(pin,'a'*64)
                self.assertEqual(list(Path(folder).iterdir()),[])
            smoke.side_effect=subprocess.TimeoutExpired('fixture',420)
            with self.assertRaises(subprocess.TimeoutExpired):rss_case.exercise(pin,'a'*64)
            with self.assertRaises(PermissionError):rss_case.observe(pin)
            self.assertEqual(len(list(Path(folder).iterdir())),1)

    def test_search_budget_cannot_borrow_from_expiry_or_renewal(self):
        import paired_search as search
        with (tempfile.TemporaryDirectory() as tmp,patch.object(search.time,'time',return_value=100) as wall,
              patch.object(search.time,'monotonic',return_value=40) as tick):
            home=Path(tmp)
            self.assertEqual(search.EXPIRY,125)
            for n in (108,search.SETUP-1):
                with self.assertRaises(PermissionError):search.admit_search(home,lambda:n)
                self.assertFalse((home/'search-time').exists())
            search.admit_search(home,lambda:search.SETUP)
            for minimum in (search.INITIAL,search.EXPIRED+search.EXPIRY,search.EXPIRED,search.RENEW,
                            search.PARKED,search.FINAL,search.VERIFY):
                for clock,base in ((wall,100),(tick,40)):
                    wall.return_value=100;tick.return_value=40
                    check=search.search_budget(home)
                    clock.return_value=base+search.SETUP-minimum-1;check(minimum)
                    clock.return_value+=1;check(minimum)
                    clock.return_value+=1
                    with self.assertRaises(PermissionError):check(minimum)
                    clock.return_value-=2
                    with self.assertRaises(PermissionError):check(minimum)

    def test_search_guest_counts_only_after_client_followup(self):
        import asyncio
        from types import SimpleNamespace
        search_link=SimpleNamespace(**runpy.run_path(str(ROOT/'image/search_link.py')))
        from unittest.mock import AsyncMock
        async def check(path):
            link=search_link.Link(None,None,witness=path)
            link.send=AsyncMock()
            upstream=asyncio.Queue();client=asyncio.StreamReader()
            output=asyncio.Queue()
            class Writer:
                write=output.put_nowait
                async def drain(self): pass
            host=next(iter(search_link.SEARCH))
            task=asyncio.create_task(link.exchange(1,upstream,client,Writer(),host))
            for packet in (b'\x16\x03',b'\x03\x00\x01\x02',b'handshake'):
                await upstream.put(packet)
                self.assertEqual(await asyncio.wait_for(output.get(),1),packet)
            self.assertFalse(path.exists())
            client.feed_data(b'followup')
            for _ in range(10):
                if link.send.await_count: break
                await asyncio.sleep(0)
            link.send.assert_awaited_once_with(1,b'followup')
            await upstream.put(b'response')
            self.assertEqual(await asyncio.wait_for(output.get(),1),b'response')
            await upstream.put(b'');await asyncio.wait_for(task,1)
            counts=json.loads(path.read_bytes())
            self.assertEqual((counts[host],sum(counts.values())),(8,8))
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(check(Path(tmp)/'counts'))

    def test_scope_admission(self):
        scoped = runpy.run_path(str(ROOT/'image/test-assurance-ovmf.py'))['scoped']
        self.assertEqual(scoped('prometheus.query-window','sso'),(['--private-owner-mail','--prometheus-roster'],300))
        self.assertEqual(scoped(fresh.GATEWAY,'sso'),scoped('prometheus.query-window','sso'))
        self.assertEqual(scoped('returning-corpus','sso')[0],['--private-owner-mail','--search-roster','cacorpusreader','cacorpusdenied'])
        with self.assertRaises(RuntimeError):scoped('returning-corpus','direct')
        self.assertEqual(scoped('returning-issue','direct'),(['--forgejo-roster','--decline-qbittorrent-notice'],900))
        with self.assertRaises(RuntimeError):scoped('returning-issue','sso')
        self.assertEqual(scoped('returning-decisions','direct'),([],900))
        with self.assertRaises(RuntimeError):scoped('returning-decisions','sso')
        real='workplace.searxng.real-search'
        with self.assertRaisesRegex(RuntimeError,'sibling launcher'):scoped(real,'sso')
        local,=[r for r in rows() if r['id']==fresh.CORPUS]
        with self.assertRaises(TypeError):fresh.scoped(local,lane=('search','a'*64))
        with self.assertRaises(RuntimeError): scoped(fresh.GATEWAY,'direct')
        self.assertIn('--donetick-roster',scoped('donetick.complete-task','sso')[0])
        self.assertIn('--seafile-roster',scoped('seafile.share-revoke','sso')[0])
        for key in ('workplace.lifecycle','workplace.unknown','provider.synapse','provider.matrix-authentication-service'):
            for auth in ('direct','sso'):
                with self.assertRaisesRegex(RuntimeError,'sibling launcher'):scoped(key,auth)
        from workplace_plan import LANE_MODES
        import lane_cycle
        for key,mode in LANE_MODES.items():
            self.assertEqual(lane_cycle.operation(mode),key)
            with self.assertRaisesRegex(RuntimeError,'sibling launcher'):scoped(key,'sso')
            with self.assertRaises(RuntimeError):scoped(key,'direct')
            checks=lane_cycle.selection(mode.encode()+b' '+b'a'*64)[2]
            self.assertEqual([r['id'] for r in checks if r['client']=='native'],[key])
            with self.assertRaises(PermissionError):lane_cycle.exercise(mode,'a'*64)
        self.assertEqual(scoped('qbittorrent.native-tags','direct'),([],350))
        self.assertEqual(scoped('qbittorrent.manage-tags','sso'),(['--private-owner-mail','--prometheus-roster'],350))
        with self.assertRaises(ValueError): scoped('prometheus.arbitrary','sso')
        for mode in ('direct','sso'):
            for row in rows(mode):
                refusal = {'donetick.phone-complete':'public TLS origin','kopia.restore':'independent recovery custody'}.get(row['id'])
                if refusal:
                    with self.assertRaisesRegex(ValueError,refusal): scoped(row['id'],mode)
                else:
                    roster,seconds = scoped(row['id'],mode)
                    self.assertIsInstance(roster,list)
                    self.assertGreater(seconds,0)

    def test_transfer_custody_and_client(self):
        from contextlib import nullcontext
        from disposable_vm import expected_handoff
        from unittest.mock import Mock
        self.assertEqual(expected_handoff('qbt-direct'),{'owner-native','edge-ca.pem'})
        self.assertEqual(expected_handoff('qbt-terminal'),{'owner-issuer','owner-mailbox','outsider-issuer',
                                                        'outsider-mailbox','edge-ca.pem','identity-ca.pem','mail-ca.pem'})
        for mode,driver in [('direct','native.py'),('sso','sso.cjs')]:
            row, = [r for r in rows(mode) if r['id'].startswith('qbittorrent.')]
            session = Mock(origin_profile='scoped-arpa')
            session.terminal_transport.return_value = nullcontext()
            session.handoff.return_value = nullcontext({})
            with (tempfile.TemporaryDirectory() as tmp, patch.object(fresh,'RUN',Path(tmp)),
                  patch.object(fresh,'channel',return_value=nullcontext(session)) as channel,
                  patch.object(fresh,'launch',side_effect=subprocess.TimeoutExpired('client',1)) as launch):
                with self.assertRaises(subprocess.TimeoutExpired): fresh.scoped(row)
                session.terminal_transport.assert_called_once_with()
                session.ack.assert_called_once_with(b'done\n')
                self.assertEqual(launch.call_args.args[0][-1],fresh.JOURNEYS/'qbittorrent'/driver)
                self.assertEqual(channel.call_args.args[1]['p0-qbt-bridge'],(HERE/'terminal_local.py').read_bytes())


if __name__=='__main__':
    unittest.main()

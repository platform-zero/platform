"""Offline controls: mapped-user seed and same-window cgroup witnesses."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from limits_probe import witness


class Controls(unittest.TestCase):
    def test_workplace_first_sample_requires_fresh_verified_handshake(self):
        import diagnostic
        from unittest.mock import Mock,patch
        for hello,ready,ok in [(599,1198,True),(599,1199,False),(600,601,False),(None,700,False)]:
            now=[0];vm=Mock();vm.poll.return_value=None
            ctl=Mock(supervised=True,hello_at=None,failure=None)
            ctl.working.is_set.side_effect=lambda: now[0]>=ready
            def wait(interval):
                now[0]+=interval
                if now[0]==hello:ctl.hello_at=hello
            ctl.working.wait.side_effect=wait
            with self.subTest(hello=hello,ready=ready),patch.object(diagnostic.time,'monotonic',side_effect=lambda:now[0]):
                if ok:
                    diagnostic.wait_memory(ctl,vm);ctl.check.assert_called_once_with()
                else:
                    with self.assertRaises(TimeoutError):diagnostic.wait_memory(ctl,vm)

    def test_fixed_memory_does_not_enable_hotplug_without_a_controller(self):
        import runpy
        from unittest.mock import patch
        agent = runpy.run_path(str(HERE.parents[1]/'image/guest/memory.py'))
        with patch.object(Path, 'exists', return_value=False), patch('time.sleep'), \
                patch.dict(os.environ, {}, clear=True), patch('subprocess.run') as modprobe:
            agent['main']()
            os.environ['NOTIFY_SOCKET'] = 'required'
            with self.assertRaises(RuntimeError):
                agent['main']()
            modprobe.assert_not_called()

    def test_static_creation_is_external_to_ordinary_account_restore(self):
        import base64
        from diagnostic import static_home_args
        args = static_home_args()
        values = {arg.split(':',1)[1].split('=',1)[0]:base64.b64decode(arg.split('=',3)[3])
                  for arg in args[1::2]}
        self.assertEqual(values['workplace-static'], (HERE/'static_homes.py').read_bytes())
        self.assertIn(b'Before=ssh.service', values['systemd.extra-unit.workplace-static.service'])
        self.assertIn(b'Requires=workplace-static.service', values['systemd.unit-dropin.ssh.service'])
        self.assertNotIn('workplace-withdraw',values)
        withdraw=static_home_args(revoke=True)
        self.assertIn((HERE/'sibling_suspend.py').read_bytes(),[base64.b64decode(arg.split('=',3)[3]) for arg in withdraw[1::2]])
        from workplace_plan import SIBLING_POLICIES
        for app in SIBLING_POLICIES:
            boot=static_home_args(sibling_app=app)
            self.assertLess(sum(map(len,boot))+4096,65525)
            payload=base64.b64decode(boot[-1].split('=',3)[3])
            if app=='matrix':
                self.assertTrue(payload.startswith((HERE/'sibling_client.py').read_bytes()))
                self.assertTrue(payload.endswith(b"\nentry('matrix')\n"))
                self.assertIn(b'return commission,verify',payload)
                self.assertNotIn(b'LINKED_GUARD=True',payload)
                guarded=static_home_args(sibling_app=app,linked_guard=True)
                linked=base64.b64decode(guarded[-1].split('=',3)[3])
                self.assertEqual(linked,payload.replace(b"\nentry('matrix')",b"\nLINKED_GUARD=True\n\nentry('matrix')"))
                compile(linked,'linked-client','exec')
            else:self.assertEqual(payload,(HERE/'sibling_client.py').read_bytes()+f'\nentry({app!r})\n'.encode())
            compile(payload,'sibling-client','exec')
        search=static_home_args(sibling_app='searxng',real_search=True)
        self.assertLess(sum(map(len,search))+4096,65525)
        self.assertTrue(base64.b64decode(search[-1].split('=',3)[3]).endswith(b"\nentry('searxng')\n"))
        for kwargs in [dict(sibling_app='donetick',linked_guard=True),dict(sibling_app='searxng'),dict(sibling_app='donetick',real_search=True),dict(sibling_app='donetick',revoke=True)]:
            with self.assertRaises(ValueError):static_home_args(**kwargs)
        self.assertNotIn('initial-homes', (HERE.parent/'guest/accounts.py').read_text())
        self.assertNotIn('disposable_ca', (HERE.parent/'guest/enroll.py').read_text())

    def test_sibling_agent_only_projects_fixed_synthetic_owner_and_revokes(self):
        import base64
        from unittest.mock import patch
        import sibling_agent as agent
        from diagnostic import static_home_args
        from terminal import model
        from unittest.mock import Mock
        for kwargs in [dict(revoke=True),dict(sibling_app='donetick')]:
            with self.assertRaises(ValueError):static_home_args(agent=True,**kwargs)
        payload=static_home_args(agent=True)
        self.assertLess(sum(map(len,payload))+4096,65525)
        self.assertIn((HERE/'sibling_agent.py').read_bytes(),[base64.b64decode(a.split('=',3)[3]) for a in payload[1::2]])
        peer=dict(agent.OWNER,name='capeer',uid=10001,sub='disposable-capeer')
        rows=[agent.OWNER,peer,dict(enabled=False)]
        def check():return agent.authority(rows,rows[:2])
        for pins in [[],[peer,agent.OWNER],[dict(agent.OWNER,uid=10001),peer]]:
            with self.assertRaises(PermissionError):agent.authority(rows,pins)
        with patch.object(agent,'wait') as wait:
            issued=[];agent.cycle(check,issued.append)
            self.assertEqual([c.args[0] for c in wait.call_args_list],['issue','renew','clear'])
            self.assertEqual(len(issued),3)
            self.assertNotEqual(issued[0]['bearer'],issued[1]['bearer'])
            self.assertTrue(all(r['subject']=='disposable-caowner' for r in issued))
            self.assertEqual(issued[-1],dict(check(),revoke='amazon-bedrock'))
            wait.side_effect=[None,TimeoutError];issued=[]
            with self.assertRaises(TimeoutError):agent.cycle(check,issued.append)
            self.assertEqual(len(issued),2)
            self.assertEqual(issued[-1],dict(check(),revoke='amazon-bedrock'))
        session=Mock();model(session,False);model(session,False)
        self.assertNotEqual(*[c.args[1] for c in session.wait.call_args_list])

    def test_no_combining_activity_windows(self):
        zero=dict(usage=0,memory=0,pids=0,throttled=0)
        lane=dict(usage=300000,memory=48<<20,pids=2)
        root=dict(memory=96<<20,throttled=1)
        for sample in ([zero,lane],[lane,zero]):
            self.assertFalse(witness(zero,[zero,zero],root,sample)['bothActive'])
        self.assertFalse(witness(zero,[zero,zero],zero,[lane,lane])['aggregateThrottled'])
        self.assertTrue(all(witness(zero,[zero,zero],root,[lane,lane]).values()))

    def test_joint_handoff_never_aliases_the_two_nonmembers(self):
        sys.path.insert(0,str(HERE.parents[1]/'qualification/journey_core'))
        from disposable_vm import expected_handoff
        chat=expected_handoff('element-sso')
        combined=expected_handoff('element-sso',lane_review=True)
        self.assertEqual(combined-chat,{'forgejo-subs'}|{
            'fj-'+role+'-'+kind for role in ('owner','reader','outsider','nonmember')
            for kind in ('issuer','mailbox')})
        self.assertIn('nonmember-issuer',chat)
        with self.assertRaises(ValueError): expected_handoff('element-direct',lane_review=True)

    def test_integrated_selection(self):
        import json
        import re
        from workplace_plan import NATIVE,SCOPED,HANDOFFS,inventory
        from board_link import ORIGINS
        self.assertEqual(set(ORIGINS)|{'searxng','planka','stalwart','sogo'},set(NATIVE))
        self.assertEqual(len(inventory()),15)
        core=HERE.parents[1]/'qualification'
        guest=(core/'journey_core/guest.sh').read_text()
        self.assertEqual(guest.count('/bin/bash "$CREDENTIALS_DIRECTORY/p0-workplace-cases" "$0"'),2)
        sys.path.insert(0,str(core/'journey_core'))
        from disposable_vm import workplace_case_inputs
        sequencer=workplace_case_inputs()['p0-workplace-cases'].decode()
        self.assertEqual(sequencer,(HERE/'native-cases.sh').read_text())
        tasks,=re.findall(r'for task in (planka-sso [^;]+); do',sequencer)
        self.assertEqual(tasks.split(),['localmail-direct' if k=='stalwart' else SCOPED[k] for k in HANDOFFS])
        expected={SCOPED[k] for k in NATIVE if k not in ('sogo','stalwart','searxng')}|{'localmail-direct'}
        self.assertEqual(set(tasks.split()),expected)
        self.assertEqual(len(tasks.split()),len(expected))
        profile=json.loads((HERE/'stack-workplace.json').read_text())
        self.assertEqual(set(profile),{'schemaVersion','authMode','disposableWorkplace','fragments'})
        self.assertTrue(profile['disposableWorkplace'])
        self.assertNotIn('openbao',' '.join(profile['fragments']))

    def test_integrated_probe_budget(self):
        import io,json
        from unittest.mock import patch
        import admission_link
        # Twenty ordinary commands, five search queries and seven board actions
        # must still leave a slot for the first native client and SSH renewal.
        ops=['begin']*20+['search-test']*5+['board-test']*7+['native-test','begin','complete']
        class Channel(io.BytesIO):
            replies=[]
            def write(self,data):
                self.replies.append(bytes(data))
                return len(data)
        channel=Channel(b''.join(json.dumps([op,{}]).encode()+b'\n' for op in ops))
        def reply(*args,**kwargs): return {'result':True}
        def installed(path): return path.name!='wp-device-reader'
        with patch.object(Path,'exists',installed), patch.object(Path,'is_dir',return_value=True), \
             patch.object(Path,'is_file',installed), patch.object(Path,'open',return_value=channel), \
             patch('runpy.run_path',return_value={'execute':reply,'native':reply}), \
             patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'{}\n')):
            admission_link.main()
        self.assertEqual(len(channel.replies),1+len(ops))
        self.assertEqual(json.loads(channel.replies[-3]),{'result':True})

    def test_sibling_mfa_seed_has_no_member_certificates_or_guest_signer(self):
        import json
        import uuid
        with tempfile.TemporaryDirectory() as work:
            subprocess.run([sys.executable,'-IB',str(Path(__file__).resolve()),'mfa-seed'],check=True,
                           cwd=work,timeout=60,stdout=subprocess.DEVNULL)
            base=Path(work)
            pins=json.loads((base/'pins.json').read_bytes())
            self.assertEqual(len({uuid.UUID(row['sub']) for row in pins}),3)
            self.assertEqual([row['name'] for row in pins],['caowner','capeer','excluded'])
            self.assertEqual([row['enabled'] for row in pins],[True,True,False])
            record=subprocess.check_output(['/usr/sbin/debugfs','-R','cat /peer/assurance.json','work.raw'],
                                           cwd=work,stderr=subprocess.DEVNULL)
            self.assertEqual(json.loads(record),pins[:2])
            self.assertEqual(sorted(p.name for p in base.glob('*-cert.pub')),['excluded-cert.pub'])
            self.assertFalse((base/'ca').exists())
            self.assertTrue((base/'disposable-ca').is_file())
            listing=subprocess.check_output(['/usr/sbin/debugfs','-R','ls -p /ssh','work.raw'],cwd=work,stderr=subprocess.DEVNULL)
            self.assertIn(b'/user_ca.pub/',listing)
            self.assertNotIn(b'disposable',listing)
            import base64,contextlib
            from diagnostic import static_home_args,issued_args
            from sibling_agent import issued_owner
            original=(base/'pins.json').read_bytes()
            expected=dict(issuer=pins[0]['issuer'],subject=pins[0]['sub'])
            self.assertEqual(issued_owner(pins,pins[:2],original),expected)
            for change in (dict(sub=str(uuid.uuid4())),dict(uid=10001),dict(enabled=False)):
                altered=[dict(pins[0],**change),*pins[1:]]
                with self.assertRaises(PermissionError):issued_owner(altered,altered[:2],original)
            with contextlib.chdir(work):
                Path('cycle-pins.json').write_bytes(original)
                for restart,args in enumerate((static_home_args(issued=True,agent=True),issued_args({},True))):
                    values={a.split(':',1)[1].split('=',1)[0]:base64.b64decode(a.split('=',3)[3]) for a in args[1::2]}
                    self.assertLess(sum(map(len,args))+4096,65525)
                    self.assertEqual(values['cycle-pins'],original)
                    self.assertEqual('workplace-static' in values,not restart)
                    self.assertEqual('workplace-agent' in values,not restart)
                    self.assertEqual('workplace-withdraw' in values,bool(restart))
                    self.assertEqual('cycle-check' in values,bool(restart))
                    self.assertNotIn('workplace-client',values)
                from diagnostic import retained_args
                stages=(static_home_args(private_cycle=True,sibling_app='private-native'),
                        retained_args(private_cycle=True),issued_args({},True,private_cycle=True))
                for stage,args in enumerate(stages):
                    values={a.split(':',1)[1].split('=',1)[0]:base64.b64decode(a.split('=',3)[3]) for a in args[1::2]}
                    self.assertLess(sum(map(len,args))+4096,65525)
                    self.assertEqual(values['cycle-pins'],original)
                    self.assertNotIn(b'PRIVATE KEY',b''.join(values.values()))
                    for name,expected_stage in [('workplace-static',0),('workplace-client',0),('workplace-agent',1),
                                                ('workplace-retained',1),('workplace-withdraw',2)]:
                        self.assertEqual(name in values,stage==expected_stage)
                    if stage:
                        self.assertIn(b'Requires=cycle-offline.service',values['systemd.unit-dropin.ssh.service'])
                        self.assertIn(b'meta skuid 10000-19999 drop',values['cycle-deny'])
                        self.assertIsNone(json.loads(values['cycle-network'])['internet'])
                    else:
                        for actor in pins[:2]:self.assertIn(actor['sub'].encode(),values['workplace-client'])
                        self.assertNotIn(pins[2]['sub'].encode(),values['workplace-client'])
                        compile(values['workplace-client'],'issued-client','exec')

    def test_private_ext4_seed(self):
        # Exercise the same non-root UID mapping that rejected chown(0) in pair5.
        with tempfile.TemporaryDirectory() as work:
            subprocess.run(['unshare','--user','--map-current-user','--net','--keep-caps',
                            'setpriv','--no-new-privs','--inh-caps=-all','--ambient-caps=-all',
                            sys.executable,'-IB',str(Path(__file__).resolve()),'seed'],
                           check=True,cwd=work,timeout=60,stdout=subprocess.DEVNULL)
            self.assertEqual((Path(work)/'work.raw').stat().st_uid,os.getuid())
            for name in ('ssh/host','ssh/disposable_ca','ssh/policy.json','peer/ca.pem','peer/network.json','accounts.json'):
                result=subprocess.check_output(['/usr/sbin/debugfs','-R','stat /'+name,'work.raw'],
                                               cwd=work,stderr=subprocess.DEVNULL)
                self.assertRegex(result,rb'User:\s+0\s+Group:\s+0\s+')
                self.assertRegex(result,rb'Mode:\s+0600\s+')


if __name__=='__main__':
    if sys.argv[1:]==['mfa-seed']:
        from diagnostic import seed
        os.umask(0o077)
        Path('fixture.pem').write_text('fixture')
        seed(peer_ca=Path('fixture.pem'),sibling=True,sibling_mfa=True)
    elif sys.argv[1:]==['seed']:
        from diagnostic import seed
        os.umask(0o077)
        Path('fixture.pem').write_text('fixture')
        seed({'test':True},Path('fixture.pem'),native_services=True)
    else:
        unittest.main()

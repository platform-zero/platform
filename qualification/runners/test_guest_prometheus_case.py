"""Synthetic IPC, unclaimed scratch files and public source copies only; never run a relay/guest."""
import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name+'.py'))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


core, transport = load('guest_prometheus_case'), load('guest_prometheus_transport')
PH = 'f'*64


class Contracts(unittest.TestCase):
    def test_private_window_round_trip_and_pre_relay_rejection(self):
        # Real JS serialization (including a fractional raw timestamp), not a phase receipt.
        js = """const h=require('node:crypto'), c=require('./guest_prometheus_contract.cjs'), s=require('./guest_prometheus_history.cjs');
        const samples=[[1799999966.921,'1799999900'],[1799999981.921,'1799999900']],end=1800000000;
        const bytes=JSON.stringify([s.ORIGIN,s.expression(end),samples]);
        const o={binding:'a'.repeat(64),installIntent:'b'.repeat(64),window:{end,samples,series:s.SERIES,sha256:h.createHash('sha256').update(bytes).digest('hex')}};
        process.stdout.write(JSON.stringify([o,c.oraclePin(o)]));"""
        o, commit = json.loads(subprocess.check_output(['node','-e',js],cwd=HERE))
        self.assertEqual(core.checked_oracle(o,'a'*64,'b'*64),commit)
        with self.assertRaises(ValueError): core.checked_oracle(o,'c'*64,'b'*64)
        for changed in ({'end':1800000060}, {'samples':[[1800000001,'1799999900']]*2}, {'series':'up'}):
            with self.assertRaises(ValueError): core.checked_oracle(dict(o,window=dict(o['window'],**changed)),'a'*64,'b'*64)

    def test_host_requires_real_spent_intent_prior_to_each_excluded_grant(self):
        for phase in core.PHASES:
            events = []
            grants = []
            for role in ('operator','excluded'):
                first = phase == 'first-use' and role == 'excluded'
                for action in (('temporary-password','enroll-totp','change-password','redeem-mail') if first else ('enrolled-password','original-otp')):
                    if first: events.append({'role':role,'intent':action,'phaseIntent':PH})
                    events.append({'role':role,'grant':action, **({'seed':'synthetic'} if action=='enroll-totp' else {})})
                    grants.append((role,action))
            def run(rows):
                pipe = Mock(); pipe.receive.side_effect = [*rows, {'test':'done'}]; calls=[]
                def ack(role, action, intent):
                    self.assertEqual(intent,PH); calls.append(('intent',role,action)); return 'e'*64
                def grant(role,action,seed):
                    if phase=='first-use' and role=='excluded': self.assertEqual(calls[-1],('intent',role,action))
                    calls.append(('grant',role,action)); return 'unit-only'
                result = transport.exchange(pipe, {'phase':phase,'phaseIntent':PH}, ack if phase=='first-use' else None, grant)
                self.assertEqual([(r,a) for t,r,a in calls if t=='grant'],grants);return result
            self.assertEqual(run(events), {'test':'done'})
            for bad in ([dict(events[0],role='visitor'),*events[1:]], [events[1],*events[1:]],
                        [*events[:2],{'role':'excluded','grant':'temporary-password'},*events[3:]]):
                with self.assertRaises(ValueError): run(bad)

    def test_lost_first_use_ack_prevents_retry(self):
        save=runpy.run_path(str(HERE.parent/'scripts/qualified-runner.py'))['save']
        case=Mock();case.binding={'case':core.KEY,'privateOwnerDelivery':True,'policySha256':'c'*64};case.index=0;case.pending=PH
        case.records={'case-intent.json':'a'*64,'first-use-intent.json':PH}
        actor=lambda i,l,e:{'subject':'00000000-0000-4000-8000-00000000000'+i,'login':l,'email':e}
        actors={'operator':actor('1','labowner','labowner@p0.invalid'),'excluded':actor('2','metricsvisitor','metricsvisitor@p0.home.arpa')}
        with tempfile.TemporaryDirectory() as tmp:
            case.root=Path(tmp); case.publish.side_effect=lambda n,v:save(case.root/n,v)
            def interrupted(packet,ack):
                self.assertEqual(packet['original'],None);self.assertTrue(core.hexpin(ack('excluded','temporary-password',PH)))
                with self.assertRaises(ValueError): ack('excluded','temporary-password',PH)
                raise TimeoutError('synthetic uncertain acknowledgement')
            invoke=lambda fn:core.run_phase(case,'first-use',actors['operator']['subject'],actors,'c'*64,'d'*64,fn)
            with self.assertRaises(TimeoutError): invoke(interrupted)
            with self.assertRaises(FileExistsError): invoke(lambda *_: self.fail('retried credential release'))
            self.assertFalse((case.root/core.WINDOW).exists())

    def test_mail_only_for_original_excluded_actor_on_first_use(self):
        mail=Mock();box=Mock(); box.__enter__=Mock(return_value=object());box.__exit__=Mock(return_value=False)
        mail._inbox.return_value=box
        mail._await_link.side_effect=lambda client,seconds,parse:parse(b'no-message-content')
        mail._verification_link.return_value='unit-only'
        actor={'subject':'00000000-0000-4000-8000-000000000002','login':'metricsvisitor','email':'metricsvisitor@p0.home.arpa'}
        args=dict(ca=b'test',ca_sha=hashlib.sha256(b'test').hexdigest(),leaf_sha='e'*64,password=b'x')
        with core.excluded_mail(mail,'first-use',actor,**args) as read:
            self.assertEqual(read(),'unit-only');mail._verification_link.assert_called_once_with(b'no-message-content',actor['subject'],actor['email'],'p0v3-edge')
            with self.assertRaises(ValueError): read()
        for p in ('reboot','restore'):
            with self.assertRaises(ValueError), core.excluded_mail(mail,p,actor,**args): self.fail()
        self.assertEqual(mail._inbox.call_count,1)

    def test_opt_in_and_receipt_proposals_apply_only_on_temporary_copies(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch=Path(tmp); paths=[]
            for patch in ('prometheus-roster.patch','prometheus-phase.patch','prometheus-manifest.patch'):
                f=HERE.parent/'coordination/browser-audit/proposals'/patch
                names=[line[6:] for line in f.read_text().splitlines() if line.startswith('--- a/')]
                for name in names:
                    target=scratch/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,target)
                for args in (['--check'],[]): subprocess.run(['git','apply','--no-index',*args,str(f)],cwd=scratch,check=True)
                paths+=names
            for name in paths:
                if name.endswith('.sh'): subprocess.run(['bash','-n',scratch/name],check=True)
                if name.endswith('.py'): compile((scratch/name).read_bytes(),name,'exec')
            manifest='qualification/cases/manifest.json'
            baseline=json.loads((ROOT/manifest).read_bytes()); proposed=json.loads((scratch/manifest).read_bytes())
            self.assertEqual(proposed['cases'],baseline['cases'])
            metric, *previous=proposed['applianceCases'];self.assertEqual(previous,baseline['applianceCases'])
            self.assertEqual(metric['url'],core.ORIGIN+'/');self.assertEqual(metric['adapter'],'runners/prometheus-browser.py')
            self.assertTrue(all((HERE.parent/f).is_file() for f in metric['runnerFiles']))
            notice=scratch/'notice';notice.write_text('Offline parser sample; not consent.\n')
            args=[sys.executable,'-IB',scratch/'image/commission-policy.py','--owner-login','labowner','--owner-email','labowner@p0.invalid','--planka-notice',notice]
            for flags,head in [([], 'V1'),(['--private-owner-mail'],'V2'),(['--private-owner-mail','--prometheus-roster'],'PROMETHEUS-V1')]:
                out=scratch/head;subprocess.run([*args,*flags,out],check=True);lines=out.read_text().splitlines()
                self.assertEqual(lines[0],'P0-COMMISSION-'+head);self.assertIn('qbittorrent=not-accepted',lines)
            for flags in (['--prometheus-roster'], ['--private-owner-mail','--prometheus-roster','--seafile-roster','a','b']):
                self.assertNotEqual(subprocess.run([*args,*flags,scratch/'invalid'],stderr=subprocess.DEVNULL).returncode,0)
                self.assertFalse((scratch/'invalid').exists())
            scope=runpy.run_path(str(scratch/'qualification/runners/appliance_keycloak_case.py'))
            self.assertNotIn(core.KEY,scope['ORIGINS'])  # no admission via the generic Keycloak path


if __name__ == '__main__': unittest.main()

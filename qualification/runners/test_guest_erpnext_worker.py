#!/usr/bin/python3
"""ERP source controls; only synthetic policy bytes and an empty temporary directory."""
import json
import runpy
import re
import textwrap
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch
import guest_erpnext_worker as w
import guest_keycloak_browser as identity

ROOT = Path(__file__).resolve().parents[2]


def fixture():
    policy = b'P0-COMMISSION-ERP1\nowner-login=operator\nowner-email=operator@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nerp-restricted=restricted\nOffline display text only.\n'
    p = {'siteId':'00000000-0000-4000-8000-000000000001','company':w.COMPANY,'policySha256':w.digest(policy),'imageSha256':'b'*64,'actors':{}}
    for i,r in enumerate(w.GROUPS):
        p['actors'][r] = {'login':r,'email':r + ('@p0.invalid' if not i else '@p0.home.arpa'),
                          'subject':'00000000-0000-4000-8000-00000000000'+str(i+2)}
    return p,policy


class Worker(unittest.TestCase):
    def test_separate_operator_intent_immutable_and_not_an_observation(self):
        p,policy=fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'erpnext';root.mkdir(mode=0o700)
            reads={'/api/method/frappe.auth.get_logged_user':{'message':'setup@example.test'},
                   '/api/resource/User/setup%40example.test':{'data':{'name':'setup@example.test','enabled':1,'user_type':'System User','roles':[{'role':'System Manager'}]}},
                   '/api/resource/Company?limit_page_length=1':{'data':[]}}
            setup=('setup@example.test', reads.__getitem__)
            with self.assertRaises(ValueError): w.begin_operator_setup(identity,root,p,policy.replace(b'ERP1',b'V2'),*setup)
            with self.assertRaises(ValueError): w.begin_operator_setup(identity,root,p,policy,p['actors']['operator']['email'],reads.__getitem__)
            self.assertFalse(list(root.iterdir()))
            pin=w.begin_operator_setup(identity,root,p,policy,*setup)
            self.assertEqual([root/'setup.intent.json'],list(root.iterdir()))
            data=(root/'setup.intent.json').read_bytes();self.assertEqual(pin,w.digest(data))
            self.assertEqual(json.loads(data),{'binding':w.binding(p),'defaults':w.DEFAULTS,'setupActorSha256':w.digest(setup[0].encode())})
            with self.assertRaises(ValueError): w.begin_operator_setup(identity,root,p,policy,*setup)
            reads['/api/resource/Company?limit_page_length=2']={'data':[]}
            with self.assertRaises(ValueError): w.finish_operator_setup(identity,root,p,policy,*setup,pin)
            reads['/api/resource/Company?limit_page_length=2']={'data':[{'name':w.COMPANY}]}
            reads['/api/resource/Company/Wattle%20Creek%20Workshop']={'data':dict(doctype='Company',owner=setup[0],name=w.COMPANY,company_name=w.COMPANY,
                country='Australia',abbr='WCW',default_currency='AUD',creation='2026-01-01 01:23:45.123456')}
            w.finish_operator_setup(identity,root,p,policy,*setup,pin)
            with self.assertRaises(ValueError): w.finish_operator_setup(identity,root,p,policy,*setup,pin)
            self.assertEqual(data,(root/'setup.intent.json').read_bytes())

    def test_only_matching_policy_journey_may_start(self):
        p,policy=fixture()
        for bad in [policy.replace(b'ERP1',b'V4'),policy+b'foo',policy.replace(b'=restricted',b'=operator'),policy.replace(b'=private-delivery',b'=off')]:
            q={**p,'policySha256':w.digest(bad)} if not bad.endswith(b'foo') else p
            with self.assertRaises(ValueError):w.check_policy(bad,q)
        with self.assertRaises(ValueError):w.binding({**p,'company':'Other Company'})
        alias=dict(p['actors']['restricted'],subject=p['actors']['operator']['subject'])
        with self.assertRaises(ValueError):w.binding({**p,'actors':{**p['actors'],'restricted':alias}})

    def test_no_redeem_mail_or_reseed_in_returning_phase(self):
        p,_=fixture();o={'binding':w.binding(p),'customerId':'CUST-1','customerName':'Workshop customer '+'a'*24,
             'companyCreated':'2026-01-01 01:02:03','customerCreated':'2026-01-01 03:04:05'}
        for phase in ('reboot','restore'):
            for action in ('redeem-mail','temporary','enroll-totp','saveCustomer'):
                pipe=Mock();pipe.receive.return_value={'role':'operator','action':action};save=Mock()
                with self.assertRaises(ValueError):w.exchange(pipe,phase=phase,p=p,setup_created=o['companyCreated'],original=o,credentials={'operator':{}},save=save,open_box=None,helper=None)
                save.assert_not_called();self.assertEqual(1,pipe.send.call_count)

    def test_uncertain_save_intent_is_before_ack(self):
        p,_=fixture();pipe=Mock();name='Workshop customer '+'a'*24
        pipe.receive.side_effect=[{'role':'operator','action':k,**({'seed':'A'*16} if k=='enroll-totp' else {})} for k in
                                  ('temporary','replacement','enroll-totp','redeem-mail','erp-password')]+[{'saveCustomer':name}]
        @contextmanager
        def open_box(*_):yield lambda:'offline-only'
        writes=[]
        def journal(n,_):
            writes.append(n)
            if n=='customer.intent.json':raise OSError('offline failed fsync control')
        creds={'operator':dict(temporary='1'*64,mail='2'*64,replacement='3'*64,native='4'*64)}
        with self.assertRaises(OSError):w.exchange(pipe,phase='install',p=p,setup_created='2026-01-01 01:02:03',original=None,credentials=creds,save=journal,open_box=open_box,helper=Mock())
        self.assertEqual('customer.intent.json',writes[-1]);self.assertNotIn({'armed':True},[call.args[0] for call in pipe.send.call_args_list]);self.assertEqual(len(writes),len(set(writes)))

    def test_native_visitor_is_opt_in_only_and_denied_by_native_permissions(self):
        # Execute only the two integrated Python blocks against a Frappe model.
        src=(ROOT/'src/main/kotlin/net/datamancy/platform/ErpNextRuntime.kt').read_text()
        def block(label):
            return compile(textwrap.dedent(src.split('val '+label+' = if (!siteOwner) "" else """',1)[1].split('""".trimIndent()',1)[0]),'<offline visitor control>','exec')
        env={};frappe=Mock();ns={'os':SimpleNamespace(environ=env),'re':re,'require':lambda ok,_:w.need(ok),'passwords':('A'*64,),
            'assert_owner':'operator','owner_email':'operator@p0.invalid','role':'P0v3 Ledger Operator','frappe':frappe,
            'update_password':Mock(),'check_password':lambda email,_:email}
        exec(block('visitorInput'),ns);exec(block('visitorEnroll'),ns);self.assertEqual([],frappe.mock_calls)
        env['ERP_VISITOR_LOGIN']='visitor'
        with self.assertRaises(ValueError):exec(block('visitorInput'),ns)
        env.update(ERP_DESK_FIXTURE='workshop-v1',ERP_VISITOR_PASSWORD='1'*64)
        exec(block('visitorInput'),ns);frappe.db.exists.return_value=False;frappe.get_roles.return_value=['All','P0v3 Desk Visitor'];frappe.has_permission.return_value=False
        exec(block('visitorEnroll'),ns)
        self.assertEqual({'role':'P0v3 Desk Visitor'},frappe.get_doc.return_value.append.call_args.args[1]);self.assertEqual('visitor@p0.home.arpa',frappe.get_doc.call_args.args[0]['email'])
        frappe.has_permission.return_value=True
        with self.assertRaises(ValueError):exec(block('visitorEnroll'),ns)
        frappe.db.exists.return_value=True
        with self.assertRaises(ValueError):exec(block('visitorEnroll'),ns)
        env['ERP_VISITOR_LOGIN']='operator'
        with self.assertRaises(ValueError):exec(block('visitorInput'),ns)

    def test_operator_encoder_default_and_opt_in(self):
        # Write only a synthetic, explicit nonacceptance review record.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);_,sample=fixture();policy=sample.replace(b'owner-login=operator',b'owner-login=labowner').replace(b'operator@p0.invalid',b'labowner@p0.invalid')
            notice=root/'notice';notice.write_bytes(policy.split(b'\n',6)[-1]);out=root/'out';args=[sys.executable,'-IB',ROOT/'image/commission-policy.py','--owner-login','labowner','--owner-email','labowner@p0.invalid','--private-owner-mail','--planka-notice',notice]
            subprocess.run(args+[out],check=True);self.assertTrue(out.read_bytes().startswith(b'P0-COMMISSION-V2\n'));self.assertNotIn(b'erp-restricted=',out.read_bytes());out.unlink()
            self.assertNotEqual(0,subprocess.run(args+['--erp-roster','labowner',out],stderr=subprocess.DEVNULL).returncode);self.assertFalse(out.exists())
            subprocess.run(args+['--erp-roster','restricted',out],check=True);self.assertEqual(out.read_bytes(),policy)

    def test_setup_commitment_is_independent_of_guest_candidates(self):
        host=runpy.run_path(str(ROOT/'qualification/runners/guest_erpnext_host.py'))
        p,policy=fixture(); bind=w.check_policy(policy,p)
        start=w.raw({'binding':bind,'defaults':w.DEFAULTS,'setupActorSha256':'b'*64})
        company={'binding':bind,'sourceIntent':w.digest(start),'companyCreated':'2026-01-01 01:02:03'}
        receipt=w.raw(company)
        with tempfile.TemporaryDirectory() as d:
            case=Path(d); vm=case/'vm'; vm.mkdir(mode=0o700)
            intent=w.raw({'case':'erpnext--workflow--web--browser','mode':'scoped-appliance-browser',
                          'imageSha256':p['imageSha256'],'policySha256':p['policySha256']})
            def protected(path,value):
                path.write_bytes(value);path.chmod(0o600)
            protected(case/'case-intent.json',intent);protected(vm/'erp-policy',policy)
            checker=host['check_setup_custody']; consume=host['consume']
            with patch.dict(consume.__globals__,packet=lambda *_:(p,identity.read_json(start),company,{}, {}, None, None)), \
                    patch.object(host['identity'],'bind_namespace',side_effect=AssertionError('worker must not start')):
                with self.assertRaises(FileNotFoundError):
                    consume('install',vm/'erpnext',p['policySha256'],p['imageSha256'],'-',None,None,None,b'test')
                self.assertFalse((vm/'erpnext').exists())
                self.assertFalse((vm/'erp-native.json').exists())
            pins=w.raw({'caseIntentSha256':w.digest(intent),'binding':bind,'setupIntentSha256':w.digest(start),
                        'companyReceiptSha256':w.digest(receipt)})
            protected(case/'erp-setup-custody.json',pins)
            self.assertEqual(checker(case,p,policy,start,receipt),w.digest(pins))
            with self.assertRaises(ValueError):
                checker(case,p,policy,start,w.raw(dict(company,companyCreated='2026-01-01 01:02:04')))
            second=w.raw(dict(identity.read_json(start),setupActorSha256='c'*64))
            with self.assertRaises(ValueError):
                checker(case,p,policy,second,w.raw(dict(company,sourceIntent=w.digest(second))))
            protected(case/'case-intent.json',w.raw(dict(identity.read_json(intent),invocationId='different')))
            with self.assertRaises(ValueError):checker(case,p,policy,start,receipt)

    def test_current_shared_selector_cannot_run_identity_only_as_erp(self):
        module=runpy.run_path(str(ROOT/'qualification/runners/appliance_keycloak_case.py'))
        with self.assertRaises(ValueError):
            module['execute']({'case':'erpnext--workflow--web--browser'},{'serviceId':'erpnext'},(None,)*5,None,None,False)

if __name__=='__main__':unittest.main()

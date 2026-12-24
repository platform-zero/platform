"""Returning-client admission. Never call a live account or a container runtime."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import gateway_grants as grants
import commission_reads as commission


def owned(meta):
    from types import SimpleNamespace
    return SimpleNamespace(st_uid=0,st_mode=meta.st_mode,st_nlink=meta.st_nlink,st_size=meta.st_size,
                           st_dev=meta.st_dev,st_ino=meta.st_ino,st_mtime_ns=meta.st_mtime_ns,st_ctime_ns=meta.st_ctime_ns)


class Returning(unittest.TestCase):
    def setUp(self):
        self.site = str(uuid.uuid4())
        self.key = 'prometheus.query-window'
        self.now = int(time.time())
        def account(user):
            return dict(user=user,subject=str(uuid.uuid4()),password=secrets.token_urlsafe(24),
                        secret=secrets.token_hex(20).translate(str.maketrans('0123456789','ABCDEFGHIJ')).upper())
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        plan=self.root/'plan'
        plan.write_bytes(b'original plan')
        for module in (grants,commission):
            self.enterContext(patch.object(module,'PLAN',plan))
            self.enterContext(patch.object(module,'SITE',self.root))
        self.grant = dict(site=self.site,journey=self.key,until=self.now+3600,
                          planSha256=hashlib.sha256(plan.read_bytes()).hexdigest(),
                          owner=account('cametricsoperator'), outsider=account('cametricsdenied'))
        self.fixture = dict(self.grant,owner=dict(self.grant['owner'],user='metricsoperator'),
                            outsider=dict(self.grant['outsider'],user='metricsdenied'))

    def test_application_diagnostic_never_commits_or_exports_unknown_labels(self):
        import installed as ca
        import ca_custody as custody
        key='jellyfin.play-resume'
        marker=self.root/'observe-stage';marker.touch()
        raw=custody.BOOT.read_bytes()+key.encode()+b'\n'
        with patch.object(custody,'directory') as directory,patch.object(custody,'read_private',return_value=(raw,None)) as access:
            self.assertTrue(ca.diagnostic_enabled(self.root,key))
            directory.assert_called_once_with(self.root);access.assert_called_once_with(marker,256)
            self.assertFalse(ca.diagnostic_enabled(self.root,'another'))
            access.return_value=(b'old-boot\n'+key.encode()+b'\n',None)
            self.assertFalse(ca.diagnostic_enabled(self.root,key))
        marker.unlink()
        case=('jellyfin','web')
        setting=('PW_JELLYFIN_MODE','sso')
        for key,(target,options) in ca.RETURN_SELECTORS.items():
            settings=tuple(options.items())
            accepted=ca.return_modes(settings[::-1],key=key,case=target)
            self.assertEqual(accepted['PW_CASE_ROSTER'],{'crowdsec.decide-address':'op-guard','livekit.peer-call':'call-web',
                'erpnext.create-customer':'desk-customer-writer','firefly-iii.import-once':'finance-importer',
                'mastodon.private-mention':'social-web','planka.move-card':'board-project-lead','seafile.share-revoke':'files-web','onlyoffice.coedit':'office-files'}.get(key,'original'))
            self.assertEqual('PW_SHARED_ISSUER_LOGOUT' in accepted,target[0] in ('sogo','seafile'))
            missing_or_duplicate=(settings[:-1],settings+settings) if settings else ((setting,), (('PW_CA_FRESH','1'),))
            for invalid in (*missing_or_duplicate,settings+(('PW_MAIL_PORT','2993'),)):
                with self.assertRaises(PermissionError):ca.return_modes(invalid,key=key,case=target)
            with self.assertRaises(PermissionError):ca.return_modes(settings,key=key,case=('other','web'))
        modes=ca.return_modes((setting,))
        for forged in ((setting,setting),(('PW_MAIL_PORT','2993'),),(('PW_CA_FRESH','1'),),(('PW_JELLYFIN_MODE','direct'),)):
            with self.assertRaises(PermissionError):ca.return_modes(forged)
        path=self.root/'client-phase'
        for error in (ca.sp.CalledProcessError(1,['node']),ca.sp.TimeoutExpired(['node'],10)):
            for value in ('saved-position','reset-position','member-signin','caller-signin','not-allowed','secret\ntext'):
                path.write_text(value+'\n');seen=[]
                with patch.object(ca,'launch',side_effect=error) as launch:
                    with self.assertRaises(type(error)):
                        ca.read_client(self.root,b'{}',seen.append,['node'],10,(),case=case,modes=modes)
                    launch.assert_called_once()
                    self.assertEqual(launch.call_args.kwargs['env']['PW_FULL_FAILURE_STEP'],case[0])
                    self.assertEqual(launch.call_args.kwargs['env'][setting[0]],'sso')
                    self.assertFalse({'PW_CA_FRESH','PW_MAIL_PORT'}&launch.call_args.kwargs['env'].keys())
                    self.assertEqual(seen,['launch',value] if value in ('saved-position','reset-position','member-signin') else ['launch'])

    def test_phone_diagnostic_is_silent_bounded_and_never_relaunches(self):
        import installed as ca
        from failure_steps import step_exit
        case=('homeassistant','stock-android');env={'PW_SITE':str(self.root)}
        code=step_exit(case,'phone-trigger');self.assertNotIn(code,(1,119))
        for failure,content,expected in (
                (ca.sp.CalledProcessError(code,[]),'untrusted','phone-trigger'),
                (ca.sp.CalledProcessError(119,[]),'phone-trigger',None),
                (ca.sp.TimeoutExpired([],1),'phone-transition','phone-transition'),
                (ca.sp.TimeoutExpired([],1),'untrusted',None),
                (ca.sp.TimeoutExpired([],1),'welcome\nphone-trigger',None),
                (None,'phone-trigger','receipt')):
            (self.root/'client-phase').write_text(content+'\n');seen=[]
            with patch.object(ca,'launch',side_effect=failure) as launch:
                def run():ca.phone_client(seen.append,case,['bound'],env,object(),1500)
                if failure:
                    with self.assertRaises(type(failure)):run()
                else:run()
                launch.assert_called_once()
                for stream in ('stdin','stdout','stderr'):self.assertEqual(launch.call_args.kwargs[stream],ca.sp.DEVNULL)
                self.assertEqual(seen,['launch']+([expected] if expected else []))

    def test_read_client_commits_only_after_private_receipt(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        import installed as ca
        events=[]
        @contextmanager
        def grant(*args,assessment):
            self.assertEqual(assessment,self.site)
            events.append('spent')
            yield b'{}'
            events.append('commit')
        def launch(command,*,env,returning,check,**kwargs):
            self.assertTrue(returning and check)
            self.assertEqual(Path(env['PW_SITE'],'grant.json').read_bytes(),b'{}')
            events.append('client')
        transport=self.enterContext(patch.object(ca,'transport'))
        self.enterContext(patch.object(ca.shutil,'copyfile'))
        self.enterContext(patch.object(ca,'install_site_trust'))
        self.enterContext(patch.object(ca.Local,'client_uid',return_value=99))
        self.enterContext(patch.object(ca,'launch',side_effect=launch))
        self.enterContext(patch.object(ca,'selected',return_value=SimpleNamespace(args=[],seconds=60)))
        for reader in (*ca.DIRECT.values(),None):
            if reader:self.enterContext(patch.object(reader,'scope'))
            with self.subTest(reader=reader),patch.object(reader or ca,'grant_for',grant), \
                 patch.object(ca,'matches_receipt') as direct,patch.object(ca,'gateway_receipt') as gateway:
                def read():
                    if reader:ca.direct_read(reader,events.append,self.site)
                    else:ca.gateway_read(self.key,events.append,self.site)
                events.clear();transport.side_effect=RuntimeError('offline')
                with self.assertRaisesRegex(RuntimeError,'offline'):read()
                self.assertEqual(events,['trust','transport'])
                transport.side_effect=None;events.clear()
                direct.return_value=False;gateway.side_effect=RuntimeError('no receipt')
                with self.assertRaisesRegex(RuntimeError,'receipt'):read()
                self.assertEqual(events,['trust','transport','grant','spent','launch','client','receipt'])
                events.clear();direct.return_value=True;gateway.side_effect=None
                read()
                self.assertEqual(events[-3:],['receipt','commit','cleanup'])
                self.assertEqual((direct.call_count,gateway.call_count),(2,0) if reader else (0,2))

    def test_kopia_operator_pin_cooldown_and_native_replacement(self):
        import kopia_case as k
        from contextlib import nullcontext
        repo=self.root/'repo';repo.mkdir();path=repo/'sample';path.write_bytes(b'first')
        fingerprint=k.repository(repo);path.write_bytes(b'second');self.assertNotEqual(k.repository(repo),fingerprint)
        path.unlink();path.symlink_to(self.root/'outside')
        with self.assertRaises(PermissionError):k.repository(repo)
        original=path.lstat();new=self.root/'new';new.write_text('new')
        first=('a'*32,original);last=('b'*32,new.lstat())
        for delay,after,allowed in [(60,last,False),(61,first,False),(61,(last[0],original),False),
                                    (61,(first[0],last[1]),False),(61,last,True)]:
            with (patch.object(k,'audit',side_effect=[first,first,after]),
                  patch.object(k.time,'time',return_value=original.st_mtime+delay),
                  patch.object(k.c,'verified_read',return_value=nullcontext(b'{}')) as guarded):
                with nullcontext() if allowed else self.assertRaises(PermissionError):
                    with k.operation('challenge') as raw:self.assertEqual(json.loads(raw),dict(previous=first[0]))
                self.assertEqual(guarded.called,delay>=61)

    def test_lane_certificate_is_bound_before_inspection(self):
        import base64
        import subprocess as sp
        import lane_read as lane
        plan=dict(site=self.site,journey=lane.KEY,planSha256='a'*64)
        self.enterContext(patch.object(lane,'scope',return_value=plan))
        def keygen(*args):
            sp.run(['ssh-keygen','-q',*args],cwd=self.root,check=True,stdin=sp.DEVNULL)
        def key(name):
            keygen('-t','ed25519','-C','test','-N','','-f',name)
            return ' '.join((self.root/(name+'.pub')).read_text().split()[:2])
        def fp(public):return lane.fingerprint(base64.b64decode(public.split()[1]))
        record=dict(plan,issuer='https://auth.p0.home.arpa/realms/p0v3',sub=str(uuid.uuid4()),uid=10000,
                    lane=str(uuid.uuid4()),hostKey=key('host'),authority=fp(key('issuer')))
        key('member');key('other')
        principal='wp-'+hashlib.sha256((record['issuer']+'\0'+record['sub']).encode()).hexdigest()
        until=self.now+240
        def issue(*options):
            keygen('-s','issuer','-I','ca-read','-n',principal,'-V',f'-10s:0x{until:x}',*options,'member.pub')
            return (self.root/'member-cert.pub').read_text()
        data=dict(binding=record,until=until,key=(self.root/'member').read_text(),certificate=issue('-O','clear'))
        def prepare(**changes):
            path=Path(self.enterContext(tempfile.TemporaryDirectory()))
            item=dict(data,**changes)
            self.assertEqual(lane.admit(json.dumps(item).encode()),item['binding'])
            lane.prepare(path,item)
            return path
        home=prepare()
        self.assertEqual((home/'known').read_text(),'sibling '+record['hostKey']+'\n')
        with patch.object(sp,'check_output',side_effect=sp.TimeoutExpired('ssh',5)) as call:
            with self.assertRaises(sp.TimeoutExpired):lane.inspect(home)
            call.assert_called_once()
            args=call.call_args.args[0]
            self.assertIn('StrictHostKeyChecking=yes',args)
            self.assertIn('ConnectionAttempts=1',args)
            self.assertEqual(args[-1],'worklane observe assurance')
        for message,code in [(b'Host key verification failed.',40),(b'Permission denied (publickey).',41),
                             (b'worklane: busy',42),(b'worklane: not running',43),(b'worklane: inspection only',44),
                             (b'Connection refused',45),(b'untrusted detail',46)]:
            with patch.object(sp,'check_output',side_effect=sp.CalledProcessError(1,'ssh',stderr=message)) as call:
                with self.assertRaises(SystemExit) as result:lane.inspect(home)
                self.assertEqual(result.exception.code,code)
                call.assert_called_once()
                self.assertFalse((home/'observed').exists())
        for changes in [dict(until=until-1),dict(until=self.now+600),dict(key=(self.root/'other').read_text()),
                        dict(binding=dict(record,sub=str(uuid.uuid4()))),dict(binding=dict(record,uid=0)),
                        dict(binding=dict(record,authority=fp(record['hostKey']))),dict(certificate=issue())]:
            with self.assertRaises(PermissionError):prepare(**changes)

    def test_lane_inspection_stock_ssh_signs_certificate_but_rejects_bare_key(self):
        # No TCP listener or real site. Use a single sshd over stdio for each
        # independent fixture, with no shell access or inherited trust store.
        import pwd, re, subprocess as sp
        import lane_read as lane
        self.assertNotEqual(os.geteuid(),0)
        user=pwd.getpwuid(os.geteuid()).pw_name
        self.assertRegex(user,r'^[a-z_][a-z0-9_-]*$')
        self.assertTrue(re.fullmatch(r'/[a-zA-Z0-9_./-]+',str(self.root)))
        def generate(*args):
            sp.run(['ssh-keygen','-q',*args],cwd=self.root,stdin=sp.DEVNULL,check=True,timeout=5)
        for name in ('host','issuer','key'):
            generate('-t','ed25519','-N','','-C','fixture','-f',name)
        generate('-s','issuer','-I','ca-read','-n',user,'-V','-10s:+2m','-O','clear','key.pub')
        (self.root/'key.pub').unlink()
        (self.root/'known').write_text('sibling '+(self.root/'host.pub').read_text())
        config=self.root/'sshd.conf'
        policy=(HERE.parents[1]/'workplace/guest/sshd_config').read_text().splitlines()
        required=['PubkeyAcceptedAlgorithms '+lane.CERT,'AuthorizedKeysFile none',
                  'AuthenticationMethods publickey','DisableForwarding yes','PermitUserRC no']
        for rule in required:self.assertIn(rule,policy)
        config.write_text('\n'.join([*required,'HostKey '+str(self.root/'host'),
            'TrustedUserCAKeys '+str(self.root/'issuer.pub'),'AllowUsers '+user,
            'PermitTTY no','UsePAM no','PasswordAuthentication no','KbdInteractiveAuthentication no',
            'ForceCommand /usr/bin/true','']))
        with patch.object(sp,'check_output',side_effect=sp.TimeoutExpired('ssh',1)) as call:
            with self.assertRaises(sp.TimeoutExpired):lane.inspect(self.root)
        cmd=call.call_args.args[0]
        self.assertEqual(cmd[-2:],['caowner@127.0.0.1','worklane observe assurance'])
        cmd[1:1]=['-o','ProxyCommand=/usr/sbin/sshd -i -e -f '+str(config)]
        cmd[-2]=user+'@127.0.0.1'
        def connect():
            return sp.run(cmd,cwd=self.root,stdin=sp.DEVNULL,capture_output=True,timeout=10)
        self.assertEqual(connect().returncode,0)
        (self.root/'key-cert.pub').unlink()
        denied=connect()
        self.assertEqual(denied.returncode,255)
        self.assertIn(b'Permission denied (publickey',denied.stderr)

    def test_installed_inspection_uses_precommitted_issuer_and_new_receipt(self):
        import contextlib,runpy,subprocess as sp
        launch=runpy.run_path(str(HERE.parents[1]/'image/test-sibling-ovmf.py'))
        import sibling_inspection as observer,lane_read as lane
        from workplace_plan import INSPECTION,sibling_site,sibling_authority
        from ca_custody import digest,encode
        with self.assertRaises(RuntimeError):launch['exercise'](None,None,None,None,None,installed_inspect=True)
        first=launch['commission'](INSPECTION[0],self.root)
        second={'p0-ca-sibling':sibling_authority(INSPECTION[1])}
        self.assertTrue(sibling_site(INSPECTION[1],second));self.assertFalse(sibling_site(INSPECTION[0],second))
        self.assertFalse(sibling_site(INSPECTION[1],first|second))
        plan=dict(site=self.site,journey=lane.KEY,planSha256='a'*64)
        self.enterContext(patch.object(lane,'scope',return_value=plan))
        with contextlib.chdir(self.root):
            for name in ('host','read-authority'):
                sp.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',name],check=True,stdin=sp.DEVNULL)
            authority=sp.check_output(['ssh-keygen','-lf','read-authority.pub'],text=True).split()[1]
            pin=dict(issuer='https://auth.p0.home.arpa/realms/p0v3',sub=str(uuid.uuid4()),uid=10000,
                     hostKey=' '.join(Path('host.pub').read_text().split()[:2]),authority=authority)
            Path('read-pin.json').write_bytes(encode(pin))
            issued=int(time.time());launch['provision_read'](Path('payload'),installed=True)
            self.assertFalse(Path('read-authority').exists())
            self.assertEqual(set(sp.check_output(['tar','tf','payload'],text=True).split()),{'read-pin.json','grant.json'})
            grant=json.loads(sp.check_output(['tar','xOf','payload','grant.json']))
            self.assertEqual(set(grant),{'key','certificate','until'});self.assertGreaterEqual(grant['until'],issued+840)
            record=dict(plan,**pin,lane=str(uuid.uuid4()));grant['binding']=record
            with self.assertRaises(PermissionError):lane.admit(encode(grant))
            start=grant['until']-290
            with patch.object(time,'time',return_value=start):
                lane.admit(encode(grant));home=Path('home');home.mkdir();lane.prepare(home,grant)
        checks={lane.KEY:'passed','workplace.local-link':'passed','workplace.lifecycle':'blocked'}
        report=dict(timestamp=start,planSha256=plan['planSha256'],checks=checks)
        boot=str(uuid.uuid4());fields=dict(boot=boot,assessment=str(uuid.uuid4()),started=start)
        row=dict(fields,completed=start+10,intentSha256=digest(encode(dict(record,**fields))))
        receipt=dict(actorsSha256=digest(encode(record)),completions=[row])
        def check(r=report,b=receipt):observer.check(r,record,b,start,grant['until'],boot)
        check()
        for changes in [{'workplace.lifecycle':'passed'},{'workplace.local-link':'failed'},{lane.KEY:'blocked'},
                        {'workplace.matrix.encrypted-reply':'passed'}]:
            with self.assertRaises(RuntimeError):check(dict(report,checks=checks|changes))
        for changes in [dict(assessment=boot),dict(assessment='x'),dict(assessment=None),
                        dict(assessment=fields['assessment'].upper()),dict(assessment=str(uuid.uuid5(uuid.NAMESPACE_DNS,'invalid'))),
                        dict(started=float(start)),dict(completed=float(start+10))]:
            changed=dict(row,**changes)
            original={key:changed[key] for key in fields}
            changed['intentSha256']=digest(encode(dict(record,**original)))
            with self.assertRaises(RuntimeError):check(b=dict(receipt,completions=[changed]))
        for changes in [dict(boot=str(uuid.uuid4())),dict(completed=grant['until']),dict(intentSha256='0'*64)]:
            with self.assertRaises(RuntimeError):check(b=dict(receipt,completions=[dict(row,**changes)]))

    def test_assignment_grant_never_enrolls_or_changes_a_subject_or_task(self):
        import assignment_read as task
        plan=self.root/'plan'
        units=[dict(name='p0v3-vm-'+app) for app in ('caddy','postgres','donetick')]
        rows=[task.CONTRACT,dict(id='donetick.complete-task',auth='direct')]
        plan.write_text(json.dumps(dict(schema=1,units=units,functional=rows)))
        self.enterContext(patch.object(task,'PLAN',plan))
        self.enterContext(patch.object(task,'site_id',return_value=self.site))
        item=dict(id=17,title='P0 CA assignment 0123456789abcdef',dueMs=1900000000000)
        pin=dict(task.scope(),subjects=[12,13],assignment=item)
        grant=dict(binding=pin,until=self.now+1200,reader=dict(user='cataskreader',password=secrets.token_hex(32)),
                   outsider=dict(user='cataskdenied',password=secrets.token_hex(32)))
        with patch.object(task,'register') as register:
            self.assertEqual(task.admit(json.dumps(grant)),pin)
            for bad in (dict(until=self.now),dict(owner={}),dict(reader=grant['outsider']),
                        dict(binding=dict(pin,subjects=[12,12])),dict(binding=dict(pin,site=str(uuid.uuid4()))),
                        dict(binding=dict(pin,assignment=dict(item,id=True))),
                        dict(binding=dict(pin,assignment=dict(item,title='Water basil 0123456789')))):
                with self.assertRaises(PermissionError):task.admit(json.dumps(dict(grant,**bad)))
            register.assert_not_called()
        with patch.object(task,'deployment',return_value='expected'),patch.object(task,'actors',return_value=[12,13]), \
             patch.object(task,'sql',return_value=b't\n') as sql:
            self.assertEqual(task.observe(pin),'expected')
            sql.assert_called_once_with(task.ASSIGNMENT,task=17,title=item['title'],due=item['dueMs'],member=12)
            with self.assertRaises(PermissionError):task.observe(dict(pin,subjects=[13,12]))
            sql.return_value=b'f\n'
            with self.assertRaises(PermissionError):task.observe(pin)
        plan.write_text(json.dumps(dict(schema=1,units=units+[dict(name='p0v3-vm-mail')],functional=rows)))
        with self.assertRaises(PermissionError):task.scope()

    def test_handbook_single_page_and_ordered_revision_actors(self):
        import handbook_case as op
        from uuid import uuid4
        self.assertIn(op.KEY,commission.NO_TIMER)
        wiki,page,a,b=[str(uuid4()) for _ in range(4)]
        record={'wiki':wiki,'native':{'member-a':a,'member-b':b}}
        original=[page,wiki,a,b,a,'created',True];updated=[page,wiki,a,b,b,'updated',True]
        with patch.object(op,'query') as q:
            q.side_effect=[[[0,0]],[]];op.empty()
            for call in q.call_args_list:
                sql=call.args[0]
                self.assertIn('wiki."pageHistory"',sql);self.assertIn('wiki.pages',sql)
                self.assertNotIn('public.',sql)
            q.side_effect=None
            q.return_value=[original,updated]
            self.assertEqual(op.verify(record,'0123456789ab'),page.encode())
            for rows in ([original],[updated,original],[original,updated,updated],
                         [original,updated[:-1]+[False]],[original,updated[:4]+[a,'updated',True]],
                         [original,[wiki]+updated[1:]]):
                q.return_value=rows
                with self.assertRaises(PermissionError):op.verify(record,'0123456789ab')
            with self.assertRaises(PermissionError):op.verify(record,'home')

    def test_board_exact_memberships_and_saved_move(self):
        import board_case as op
        self.assertIn(op.KEY,commission.NO_TIMER)
        tag='0123456789ab';record={'native':dict(boardlead='1',boardeditor='2',boardviewer='3',boardoutsider='4')}
        row=['5','6','7','8','9','Private '+tag,'Handoff '+tag,'Inbox','Reviewed','Review '+tag,'Checked parcel '+tag,
             '1','2','2',{'1':'editor','2':'editor','3':'viewer'}]
        with patch.object(op,'query') as q:
            q.side_effect=[[[0,0,0,0,0,0]],[]];op.empty()
            self.assertEqual(q.call_args.args,(op.SAVED,))
            self.assertIn('pm.id=p.owner_project_manager_id',op.SAVED);self.assertNotIn('p.type',op.SAVED)
            def check(r,counts=None):
                q.side_effect=[[counts or [1,1,2,1,1,3]],[r]];return op.verify(record,tag)
            self.assertEqual(check(row),b'5:6:7:8:9')
            for idx,value in ((3,'7'),(7,'Reviewed'),(9,'Other'),(11,'4'),(12,'3'),(13,'4'),(14,dict(row[-1],**{'3':'editor'}))):
                with self.assertRaises(PermissionError):check(row[:idx]+[value]+row[idx+1:])
            with self.assertRaises(PermissionError):check(row,[1,1,2,1,1,4])

    def test_delivery_exact_mailbox_epoch_and_tag_without_fetch(self):
        import delivery_case as op
        from unittest.mock import Mock
        self.assertIn(op.KEY,commission.NO_TIMER)
        missing=Mock();missing.select.return_value=('NO',[None]);missing.list.return_value=('OK',[None])
        self.assertEqual(op.folder(missing,'sender',initial=True),(None,None))
        with self.assertRaises(PermissionError):op.folder(missing,'sender')
        with self.assertRaises(PermissionError):op.folder(missing,'receiver',initial=True)
        missing.list.return_value=('OK',[b'Sent'])
        with self.assertRaises(PermissionError):op.folder(missing,'sender',initial=True)
        op.commissioned(dict(epochs=[None,2]),dict(epochs=[1,2]))
        op.commissioned(dict(epochs=[None,2]),dict(epochs=[None,2]))
        op.delivered(dict(epochs=[None,2]),[(1,5),(2,9)])
        for epochs in ([None,2],[1,3],[True,2]):
            with self.assertRaises(PermissionError):op.delivered(dict(epochs=[None,2]),[(n,5) for n in epochs])
        with self.assertRaises(PermissionError):op.commissioned(dict(epochs=[1,2]),dict(epochs=[None,2]))
        with self.assertRaises(PermissionError):op.commissioned(dict(epochs=[None,2],senderEpoch=5),dict(epochs=[1,2],senderEpoch=6))
        for role,name in op.FOLDERS.items():
            box=Mock();box.response.return_value=('UIDVALIDITY',[b'912'])
            box.select.return_value=('OK',[b'0'])
            box.uid.return_value=('OK',[b''])
            self.assertEqual(op.folder(box,role),(912,None))
            box.select.assert_called_once_with(name,readonly=True)
            box.select.return_value=('OK',[b'1']);tag='abcd12345678'
            for vals in ((b'',b'5',b'5'),(b'5',b'',b''),(b'',b'5',b'6'),(b'',b'5 6',b'5')):
                box.uid.side_effect=[('OK',[n]) for n in vals]
                if vals==(b'',b'5',b'5'):
                    self.assertEqual(op.folder(box,role,tag),(912,5))
                    self.assertEqual(box.uid.call_args.args[-1],'"Local delivery ca00'+tag+'"')
                else:
                    with self.assertRaises(PermissionError):op.folder(box,role,tag)
            self.assertTrue(all(call.args[0]=='SEARCH' for call in box.uid.call_args_list))
            with self.assertRaises(PermissionError):op.folder(box,role)

    def test_desk_customer_binds_database_and_one_manual_creation(self):
        import desk_case as op
        from contextlib import contextmanager
        boot=str(uuid.uuid4());auth=self.root/'boot';auth.write_text(boot+'\n')
        claim=self.root/'ca-claims';claim.mkdir()
        subjects=[self.grant[r]['subject'] for r in op.CAST]
        record=dict(journey=op.KEY,site=self.site,subjects=subjects)
        grant=dict(binding=record,boot=boot,until=self.now+1800,operation=op.OP)
        for role,user in op.CAST.items():grant[role]=dict(self.grant[role],user=user)
        raw=op.c.encode(grant);challenge=str(uuid.uuid4())
        event=op.c.read_intent(record,dict(boot=boot,started=self.now,assessment=challenge))
        @contextmanager
        def verified(root,grants,key,admit,observe,**kwargs):
            self.assertEqual(admit(raw),record)
            yield raw
        with (patch.object(op.c,'SITE',self.root),patch.object(op.c,'BOOT',auth),
              patch.object(op.c,'verified_read',verified),patch.object(op.c,'read_private',return_value=(op.c.encode(event),None)),
              patch.object(op,'inventory') as inventory):
            for bad in (dict(boot='foreign'),dict(operation='timer'),dict(until=self.now+100),dict(outsider=grant['owner'])):
                with self.assertRaises(PermissionError):op.admit(op.c.encode(grant|bad))
            with self.assertRaises(PermissionError),op.operation(str(uuid.uuid4())):self.fail('wrong challenge')
            with op.operation(challenge) as offered:
                tag=op.token(record,event);self.assertEqual(json.loads(offered),grant|dict(tag=tag))
                inventory.assert_called_with('Workshop client '+tag)
            inventory.assert_called_with('Workshop client '+tag,saved=True)
            (claim/(op.KEY+'.reads')).touch()
            with self.assertRaises(PermissionError),op.operation(challenge):self.fail('repeated creation')
        with patch.object(op.sp,'run') as sql:
            sql.return_value.stdout=b''
            with self.assertRaises(PermissionError):op.inventory()
            self.assertIn(b'START TRANSACTION READ ONLY',sql.call_args.kwargs['input'])
            compile(op.PROBE,'probe','exec')

    def test_disposable_enrollment_custody(self):
        from commission_reads import enrolled
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            path = home/'enrolled.json'
            roles = {k:dict(self.fixture[k]) for k in grants.ROLES}
            users = [dict(id=actor.pop('subject'),username=actor['user']) for actor in roles.values()]
            (self.root/'inputs').mkdir()
            (self.root/'inputs/identity-realm.json').write_text(json.dumps(dict(users=users)))
            path.write_text(json.dumps(roles))
            path.chmod(0o600)
            uid = path.stat().st_uid
            def read(owner=uid):
                return json.loads(enrolled(home,owner,self.key,self.site,self.now))
            if uid:
                self.assertEqual(read(),self.fixture)
                self.assertEqual(json.loads(enrolled(home,uid,self.key,self.site,self.now,hourly=True)),
                                 dict(self.fixture,until=self.now+7200))
                key=grants.IDENTITY
                pair={role:dict(roles[role],user=name) for role,name in zip(grants.ROLES,grants.FIXTURES[key])}
                people=[dict(id=user['id'],username=pair[role]['user']) for role,user in zip(grants.ROLES,users)]
                (self.root/'inputs/identity-realm.json').write_text(json.dumps(dict(users=users+people)))
                for claimed in (None,people[1]['id'],people[0]['id']):
                    if claimed:pair['owner']['subject']=claimed
                    path.write_text(json.dumps(pair))
                    if claimed==people[0]['id']:
                        grant=json.loads(enrolled(home,uid,key,self.site,self.now))
                        self.assertEqual(grants.binding(grant)['subjects'],[person['id'] for person in people])
                    else:
                        with self.assertRaises(PermissionError):enrolled(home,uid,key,self.site,self.now)
                path.write_text(json.dumps(roles))
            for other in (0,uid+1):
                with self.assertRaises(PermissionError):read(other)
            for payload in (self.grant,dict(roles,owner=roles['outsider'])):
                path.write_text(json.dumps(payload))
                with self.assertRaises(PermissionError):read()
            path.write_text(json.dumps(roles))
            path.chmod(0o644)
            with self.assertRaises(PermissionError):read()
            path.chmod(0o600)
            alias = home/'alias'
            alias.hardlink_to(path)
            with self.assertRaises(PermissionError):read()
            path.unlink()
            path.symlink_to(alias)
            with self.assertRaises(OSError):read()

    def test_files_bound_library_and_distinct_objects(self):
        import files_case as libraries
        op=libraries.LIBRARIES[libraries.FILES];office=libraries.LIBRARIES[libraries.OFFICE]
        self.assertTrue(set(office.CAST.values()).isdisjoint(op.CAST.values()))
        import installed as ca
        from disposable_vm import fixture_inputs
        with patch.object(ca,'transport'),patch.object(ca.shutil,'copyfile'),patch.object(ca,'install_site_trust') as trust:
            for journey,suite in ((op.KEY,'seafile-sso'),(office.KEY,'onlyoffice-sso'),(ca.finance.EXPENSE,'firefly-sso'),(ca.handbook.KEY,'wikijs')):
                with ca.read_home(lambda _:None,identity=True,journey=journey):
                    self.assertCountEqual(trust.call_args.args[1],fixture_inputs(suite)[2])
        compile(libraries.PROBE,'files-probe','exec')
        tag='0123456789ab';rid='fcfe15d4-7b98-47b8-a580-70fd6cc1434f'
        ids=[12,13,14];first=['cold-'+tag+'.txt','1'*40];second=['proof-'+tag+'.txt','2'*40]
        with patch.object(libraries.sp,'run') as call:
            defaults=[[str(uuid.uuid4()),'5'*40] for _ in ids]
            binding={'native':ids,'defaults':defaults}
            def response(actors,library,personal=defaults):call.return_value.stdout=json.dumps([actors,library,personal]).encode()
            response(ids,[rid,[['handover-'+tag+'.docx','3'*40]]])
            self.assertEqual(office.verify(binding,tag),rid.encode())
            with self.assertRaises(PermissionError):op.inventory(tag,commissioned=True)
            response(ids,None,[]);self.assertEqual(op.inventory(),(ids,[]))
            with self.assertRaises(PermissionError):op.inventory(commissioned=True)
            response(ids,None);self.assertEqual(op.inventory(commissioned=True),(ids,defaults))
            with self.assertRaises(PermissionError):op.inventory()
            for broken in (defaults[:2],defaults[::-1],defaults[:2]+defaults[:1],defaults[:2]+[[rid,'4'*40]],defaults[:2]+[[defaults[2][0],'6'*40]]):
                response(ids,[rid,[first,second]],broken)
                with self.assertRaises(PermissionError):op.verify(binding,tag)
            response(ids,[rid,[first,second]])
            self.assertEqual(op.verify(binding,tag),rid.encode())
            with self.assertRaises(PermissionError):op.inventory()
            with self.assertRaises(PermissionError):op.verify(dict(binding,native=ids[::-1]),tag)
            for rows in ([second],[second,first],[first,second,first],[first,[second[0],first[1]]]):
                response(ids,[rid,rows])
                with self.assertRaises(PermissionError):op.inventory(tag,commissioned=True)
            response([12,13,12],None,[])
            with self.assertRaises(PermissionError):op.inventory()
            call.reset_mock()
            with self.assertRaises(PermissionError):op.inventory('../invalid')
            call.assert_not_called()

    def test_finance_separate_administrations_and_exact_withdrawal(self):
        import finance_case as f
        self.assertTrue(set.isdisjoint(*(set(op.CAST.values()) for op in f.LEDGERS.values())))
        for key,op in f.LEDGERS.items():
            subs=sorted(str(uuid.uuid4()) for _ in op.CAST)
            tag='02468ace1357';seed='fa12af12cf12';scope=dict(journey=key,site=self.site,subjects=subs)
            self.assertIn(key,commission.NO_TIMER)
            with patch.object(f,'query') as sql,patch.object(op,'scope',return_value=scope):
                start=['Separate ','Member starter '] if op.importer else ['Starter ','Separate ']
                native=[[s,1+i,3+i,5+i,start[i]+seed,7+i,9+i] for i,s in enumerate(subs[:2])]
                sql.return_value=native
                record=op.bind(seed);self.assertEqual(record['native'],[[1,3,5],[2,4,6]])
                self.assertEqual(record['accounts'],{'owner':['5','7','9'],'outsider':['6','8','10']})
                for index,bad in ((5,5),(5,None),(6,None),(6,7),(6,9),(2,3)):
                    old=native[1][index];native[1][index]=bad
                    with self.assertRaises(PermissionError):op.bind(seed)
                    native[1][index]=old
                payer=subs[int(op.importer)]
                a,b,n,amt=('Import wallet ','Garden market ','CSV groceries ','4.56') if op.importer else ('Household ','Produce stall ','Market visit ','12.34')
                debit=[payer,n+tag,a+tag,'-'+amt,True,True,10,11];credit=[payer,n+tag,b+tag,amt,True,True,10,12]
                sql.return_value=[debit,credit];op.verify(record,tag)
                with self.assertRaises(PermissionError):op.verify(record)
                for i,value in enumerate((subs[1-int(op.importer)],n+seed,b+tag,amt,False,False,42,12)):
                    wrong=debit.copy();wrong[i]=value;sql.return_value=[wrong,credit]
                    with self.assertRaises(PermissionError):op.verify(record,tag)
                for rows in ([],[credit],[debit,credit,debit]):
                    sql.return_value=rows
                    with self.assertRaises(PermissionError):op.verify(record,tag)

    def test_fixed_scope_roles_and_deadline(self):
        grants.admit(self.grant,self.key,self.site,self.now)
        grants.admit(self.fixture,self.key,self.site,self.now,fixture=True)
        with self.assertRaises(PermissionError):grants.admit(self.fixture,self.key,self.site,self.now)
        with self.assertRaises(PermissionError):grants.admit(self.grant,self.key,self.site,self.now,fixture=True)
        for change in [dict(site=str(uuid.uuid4())),dict(until=self.now+120),dict(until=self.now+90000),
                       dict(planSha256='0'*64),dict(owner=dict(self.grant['owner'],subject=self.grant['outsider']['subject'])),
                       dict(journey='node-exporter.scrape-exporter'),dict(host='other'),
                       dict(owner=dict(self.grant['owner'],user='labowner')),
                       dict(outsider=dict(self.grant['outsider'],secret=self.grant['owner']['secret']))]:
            with self.assertRaises((PermissionError,ValueError)):
                grants.admit(self.grant|change,self.key,self.site,self.now)

    def test_issuer_identity_and_roles_are_not_inferred_from_login(self):
        with patch.object(commission,'SITE',self.root),patch.object(commission.sp,'run') as query:
            commission.check_profiles([commission.house.PHONE])
            query.assert_not_called()
            users=[dict(username=name,id=str(uuid.uuid4()),enabled=True) for name in ('fjcollab','fjexcluded')]
            path=self.root/'inputs/identity-realm.json';path.parent.mkdir(exist_ok=True)
            path.write_bytes(json.dumps(dict(users=users)).encode())
            for invalid in (b'',b'f\n',b't\nt\n'):
                query.return_value.stdout=invalid
                with self.assertRaises(PermissionError):commission.check_profiles([commission.collaboration.KEY])
            query.reset_mock();query.return_value.stdout=b't\n'
            commission.check_profiles([commission.collaboration.KEY])
            self.assertEqual(query.call_count,2)
            for call,user in zip(query.call_args_list,users):
                self.assertIn('id='+user['id'],call.args[0]);self.assertIn('name='+user['username'],call.args[0])
                self.assertIn(b'BEGIN READ ONLY;',call.kwargs['input'])
                self.assertNotIn(b'credential',call.kwargs['input'])
        allowed,denied=(self.grant[role] for role in grants.ROLES)
        rows=(f"{denied['user']}|{denied['subject']}|\n{allowed['user']}|{allowed['subject']}|operators\n").encode()
        with patch.object(grants.sp,'check_output',return_value='owner') as owner,patch.object(grants.sp,'run') as run:
            run.return_value.stdout=rows
            grants.verify_accounts(self.grant)
            self.assertIn(b'BEGIN READ ONLY;',run.call_args.kwargs['input'])
            self.assertNotIn(allowed['password'],str(run.call_args))
            self.assertNotIn(denied['secret'],str(run.call_args))
            for result in (b'',rows+rows,rows.replace(b'operators',b'admins'),rows.replace(b'|\n',b'|operators\n'),
                           rows.replace(allowed['subject'].encode(),str(uuid.uuid4()).encode())):
                run.return_value.stdout=result
                with self.assertRaises(PermissionError):grants.verify_accounts(self.grant)
            owner.return_value=allowed['user']
            run.reset_mock()
            with self.assertRaises(PermissionError):grants.verify_accounts(self.grant)
            run.assert_not_called()

    def test_corpus_requires_commissioned_subjects_and_private_transport(self):
        import private_corpus as corpus
        reader,denied=grants.ACTORS[grants.CORPUS]
        grant=dict(self.grant,journey=grants.CORPUS,owner=dict(self.grant['owner'],user=reader),
                   outsider=dict(self.grant['outsider'],user=denied))
        grants.admit(grant,grants.CORPUS,self.site,self.now)
        with self.assertRaises(PermissionError):grants.admit(grant,grants.CORPUS,self.site,self.now,fixture=True)
        with self.assertRaises(PermissionError):
            grants.admit(dict(grant,owner=dict(grant['owner'],user='searchreader')),grants.CORPUS,self.site,self.now)
        full=dict(grant,owner=dict(grant['owner'],user='searchreader'),
                  outsider=dict(grant['outsider'],user='searchvisitor'))
        grants.admit(full,grants.CORPUS,self.site,self.now,fixture=True)
        with self.assertRaises(PermissionError):grants.admit(full,grants.CORPUS,self.site,self.now)
        rows=(f"{denied}|{grant['outsider']['subject']}|\n{reader}|{grant['owner']['subject']}|agents\n").encode()
        with patch.object(grants.sp,'check_output',return_value='owner'),patch.object(grants.sp,'run') as run:
            run.return_value.stdout=rows
            grants.verify_accounts(grant)
            run.return_value.stdout=rows.replace(b'agents',b'operators')
            with self.assertRaises(PermissionError):grants.verify_accounts(grant)
        inputs=self.root/'inputs';inputs.mkdir()
        engine='1'*64
        image='a'*64
        images=self.root/'images.tsv';images.write_text('searxng.oci\t'+image+'\n')
        template=b"  secret_key: '{{p0:hex:searxng-secret}}'\n    engine: p0_corpus\n"
        raw=template.replace(b'{{p0:hex:searxng-secret}}',secrets.token_hex(32).encode())
        path=inputs/'searxng-settings.yml';path.write_bytes(raw)
        digest=hashlib.sha256(raw).hexdigest()
        networks=json.dumps(dict.fromkeys(corpus.NETWORKS,{}))
        desc=f'{engine} {image} true {networks}'.encode()
        with (patch.object(corpus,'SITE',self.root),patch.object(corpus,'IMAGES',images),
              patch.object(corpus,'TEMPLATE',hashlib.sha256(template).hexdigest()),
              patch.object(corpus.subprocess,'check_output') as field,
              patch.object(corpus.subprocess,'run') as run,patch.object(corpus.cache_read,'query') as query):
            field.side_effect=lambda argv,**kw:{'search-roster':'enrolled','search-reader':reader,'search-excluded':denied}[argv[-1]]
            run.return_value.stdout=b't\n'
            good=[desc,b'',b'true\n',b'true\n',(digest+'\n').encode()]
            query.side_effect=good
            self.assertEqual(corpus.verify(),(engine,digest))
            self.assertIn(b'BEGIN READ ONLY;',run.call_args.kwargs['input'])
            run.return_value.stdout=b'f\n';query.side_effect=good
            with self.assertRaises(PermissionError):corpus.verify()
            run.reset_mock()
            for i,wrong in enumerate([desc.replace(image.encode(),engine.encode()),b'published',b'false\n',b'false\n',b'changed']):
                query.side_effect=[*good[:i],wrong]
                with self.assertRaises(PermissionError):corpus.verify()
            query.reset_mock()
            for bad in (template,raw+b'# P0 search: upstream-web-v2\n',raw+raw):
                path.write_bytes(bad)
                with self.assertRaises(PermissionError):corpus.verify()
            path.write_bytes(raw)
            field.side_effect=['enrolled','searchreader','searchvisitor']
            with self.assertRaises(PermissionError):corpus.verify()
            query.assert_not_called();run.assert_not_called()
            field.side_effect=['enrolled',reader,denied]
            with self.assertRaises(PermissionError):corpus.verify(fixture=True)
            field.side_effect=['enrolled','searchreader','searchvisitor']
            query.side_effect=good;run.return_value.stdout=b't\n'
            self.assertEqual(corpus.verify(fixture=True),(engine,digest))

    def test_dashboard_requires_the_same_resource_and_one_committed_change(self):
        import dashboard_case as d
        from contextlib import nullcontext
        uid='scrapes-123456789abc';resource=str(uuid.uuid4())
        ids=[str(uuid.uuid4()) for _ in range(3)]
        people=[[1,ids[0],'Editor'],[2,ids[1],'Viewer']]
        title='Scrape readings 123456789abc'
        panel=dict(title='Self-scrape CPU',datasource=dict(uid='p0-prometheus'),targets=[dict(expr=d.EXPR)])
        spec=dict(panels=[panel],tags=['private-journey'])
        with patch.object(d.subprocess,'check_output') as query:
            query.return_value=json.dumps([resource,title,spec,people]).encode()
            asset,actual=d.stored(uid,ids)
            self.assertEqual(actual,title);self.assertEqual(asset['native'],[1,2])
            self.assertIn(b'BEGIN READ ONLY',query.call_args.kwargs['input'])
            for different in (people[::-1]+[[3,ids[2],'Viewer']],[[1,ids[0],'Viewer'],people[1]]):
                query.return_value=json.dumps([resource,title,spec,different]).encode()
                with self.assertRaises(PermissionError):d.stored(uid,ids)
            query.return_value=json.dumps([resource,title,dict(spec,tags=[]),people]).encode()
            with self.assertRaises(PermissionError):d.stored(uid,ids)
        pin=dict(asset,subjects=ids,journey=d.KEY,site=self.site,planSha256=self.grant['planSha256'])
        roles={role:dict(user=name,subject=subject,password=secrets.token_hex(16),secret=letter*32)
               for role,name,subject,letter in zip(d.ROLES,d.NAMES,ids,'ABC')}
        raw=d.custody.encode(dict(roles,binding=pin,until=self.now+3600))
        self.assertEqual(d.admit(raw),pin)
        for changed in (dict(subject=ids[0]),dict(user='labowner'),dict(secret='A'*32)):
            with self.assertRaises(PermissionError):d.admit(json.dumps(dict(json.loads(raw),reader=dict(roles['reader'],**changed))))
        assessment=str(uuid.uuid4());intent=dict(assessment=assessment,started=self.now)
        after=d.title_for(pin,self.now)
        with (patch.object(d.custody,'verified_read',side_effect=lambda *a,**kw:nullcontext(raw)),
              patch.object(d.custody,'read_history',return_value=([],None)),
              patch.object(d.custody,'read_private',return_value=(json.dumps(intent),None)),patch.object(d,'stored') as db):
            db.side_effect=[(asset,title),(asset,after)]
            with d.operation(assessment) as delivered:
                client=json.loads(delivered)
                self.assertNotIn(assessment,delivered.decode());self.assertEqual((client['before'],client['after']),(title,after))
            for end in ((asset,title),(dict(asset,resource='replaced'),after),(dict(asset,native=[3,2]),after)):
                db.side_effect=[(asset,title),end]
                with self.assertRaises(PermissionError):
                    with d.operation(assessment):pass
            db.side_effect=[(asset,after)]
            with self.assertRaises(PermissionError):
                with d.operation(assessment):self.fail('changed dashboard released')

    def test_console_requires_distinct_exact_owner_authority(self):
        import decision_case as d
        guard=d.Console;boot=d.BOOT.read_text().strip()
        binding=dict(journey=guard.KEY,site='fixture',guard='original',console='original-console')
        grant=dict(binding=binding,boot=boot,operation=guard.OP,until=2000)
        permit=dict(grant,targets={'192.0.2.81':'18s','198.51.100.82':'30m'})
        guard.permission(binding,grant,d.encode(permit),1000)
        for bad in (grant,dict(permit,binding=dict(binding,guard='replaced')),dict(permit,boot='other'),
                    dict(permit,operation=d.OPERATION),dict(permit,targets={}),dict(permit,until=2100)):
            with self.assertRaises(PermissionError):guard.permission(binding,grant,d.encode(bad),1000)
        with self.assertRaises(PermissionError):guard.permission(binding,grant,d.encode(permit),1400)

    def test_decision_admission_needs_the_synthetic_guard_and_native_witness(self):
        import decision_case as guard
        plan=self.root/'plan'
        boot=self.root/'boot';boot.write_text(str(uuid.uuid4())+'\n')
        units=[{'name':'p0v3-vm-'+name} for name in ('postgres','guard')]
        def write(row,extra=()):
            plan.write_bytes(guard.encode(dict(schema=1,functional=[row],units=units+list(extra))))
        with (patch.object(guard,'PLAN',plan),patch.object(guard,'BOOT',boot),
              patch.object(guard,'site_id',return_value=self.site)):
            write(guard.CONTRACT)
            scope=guard.scope()
            self.assertEqual(scope,dict(journey=guard.KEY,boot=boot.read_text().strip(),site=self.site,
                                        planSha256=guard.digest(plan.read_bytes()),operation='synthetic-decisions-once'))
            for change in [dict(auth='sso'),dict(witnesses=[]),dict(id='crowdsec.decide-address')]:
                write(guard.CONTRACT|change)
                with self.assertRaises(PermissionError):guard.scope()
            write(guard.CONTRACT,[{'name':'p0v3-vm-caddy'}])
            with self.assertRaises(PermissionError):guard.scope()
        cid='a'*64;image='c'*64
        images=self.root/'images.tsv';images.write_text('crowdsec.oci\t'+image+'\n')
        networks=json.dumps(dict.fromkeys(guard.NETWORKS,{}))
        good=[f'{cid} {image} true {networks}'.encode(),b'',b'true\n',b'true\n',
              b'/usr/local/bin/crowdsec ["-c","/run/secrets/crowdsec.yaml"]\n',
              *(f'{pin}  /run/secrets/{name}\n'.encode() for name,pin in guard.PINS.items()),b'']
        with (patch.object(guard,'IMAGES',images),patch.object(guard.cache_read,'query') as query,
              patch.object(guard.sp,'run') as pg):
            pg.return_value.stdout=b't\n';query.side_effect=good
            self.assertEqual(guard.clear(),cid)
            self.assertIn(b'BEGIN READ ONLY;',pg.call_args.kwargs['input'])
            self.assertIn(b'public.bouncers',pg.call_args.kwargs['input'])
            for i in range(len(good)-1):
                query.side_effect=good[:i]+[good[0].replace(image.encode(),cid.encode()) if not i else b'changed']
                with self.assertRaises(PermissionError):guard.clear()
            query.side_effect=good;pg.return_value.stdout=b'f\n'
            with self.assertRaises(PermissionError):guard.clear()
        with patch.object(guard.sp,'check_output') as output:
            output.return_value=b'P0-DECISION passed 2 1 403\n'
            self.assertEqual(guard.exercise(360,cid),dict(expired=2,removed=1,denied=403))
            self.assertEqual(output.call_args.args[0][-2:],['--pinned',cid])
            for raw in (b'2 2 403',b'0 2 403',b'2 1 200',b'2 1 403\nextra'):
                output.return_value=b'P0-DECISION passed '+raw+b'\n'
                with self.assertRaises(RuntimeError):guard.exercise(360)

    def test_complete_task_once_binds_circle_and_requires_database_witness(self):
        import chore_case as op
        from contextlib import contextmanager
        boot=self.root/'chore-boot';boot.write_text(str(uuid.uuid4())+'\n')
        subjects={n:str(uuid.uuid4()) for n in op.CAST.values()}
        binding=dict(journey=op.KEY,site=self.site,subjects=subjects)
        grant=dict(operation='complete-task-once',boot=boot.read_text().strip(),binding=binding,until=self.now+1800)
        for i,(r,n) in enumerate(op.CAST.items()):
            grant[r]=dict(user=n,subject=subjects[n],password=uuid.uuid4().hex,secret=chr(65+i)*32)
        raw=op.c.encode(grant)
        @contextmanager
        def verified(root,grants,key,preflight,observe,**kwargs):
            self.assertEqual(preflight(raw),binding)
            yield raw
        with (patch.object(op.c,'SITE',self.root),patch.object(op.c,'BOOT',boot),
              patch.object(op.c,'verified_read',verified),patch.object(op.assignment_read,'sql',return_value=b'f\n') as sql,
              patch.object(op.task_case,'verify') as witness):
            for bad in [dict(operation='scheduled'),dict(boot='wrong'),dict(until=self.now+30),dict(reader=grant['owner'])]:
                with self.assertRaises(PermissionError):op.admit(op.c.encode(grant|bad))
            with self.assertRaises(PermissionError),op.operation('test',self.root,99):self.fail('occupied circle')
            sql.return_value=b't\n'
            with op.operation('test',self.root,99) as offered:
                self.assertEqual(raw,offered);witness.assert_not_called()
            witness.assert_called_once_with(self.root,99)
            (self.root/'ca-claims').mkdir();(self.root/'ca-claims'/(op.KEY+'.reads')).touch()
            with self.assertRaises(PermissionError):op.admit(raw)

    def test_decision_history_rotates_only_complete_attributed_pairs(self):
        import decision_case as guard
        expected=dict(site=self.site,boot=str(uuid.uuid4()),planSha256='a'*64)
        def receipt(n,rows):
            return guard.complete(rows,expected,f'{n:064x}',self.now+n*3600,dict(expired=2*n,removed=2*n+1,denied=401),
                                  intent=dict(expected,permitSha256=f'{n:064x}',started=self.now+n*3600-120))
        rows=[]
        for i in range(1,guard.WINDOW+2):
            latest=receipt(i,rows)
            self.assertLess(len(guard.encode(latest)),guard.RECEIPT_LIMIT)
            rows=latest.pop('older')+[latest]
        self.assertEqual(len(rows),168)
        self.assertEqual([r['expired'] for r in rows],list(range(4,340,2)))
        self.assertEqual(rows[-1]['actor'],'p0-local-agent')
        self.assertEqual(rows[-1]['elapsed'],120)
        legacy=dict(rows[0]);del legacy['elapsed']
        guard.validate_window([legacy,*rows[1:]],self.site)
        # Even the largest valid identifiers and reconciled timestamps must
        # fit without prematurely dropping a completed association.
        limit=2**63-1
        full=[dict(r,completed=limit-3600*(168-i),reconciled=limit-3600*(168-i)+1,
                   removed=limit-2*i,expired=limit-2*i-1,elapsed=7199) for i,r in enumerate(rows)]
        encoded=guard.encode(dict(full[-1],older=full[:-1]))
        self.assertLessEqual(len(encoded),guard.RECEIPT_LIMIT)
        self.assertEqual(guard.window(encoded,self.site),full)
        reconciled=[dict(r,reconciled=r['completed']) for r in rows]
        latest=receipt(170,reconciled)
        self.assertLess(len(guard.encode(latest)),guard.RECEIPT_LIMIT)
        self.assertEqual(guard.window(guard.encode(latest),self.site)[:-1],reconciled[1:])
        for change in (dict(site=str(uuid.uuid4())),dict(actor='other'),dict(journey='other'),dict(denied=200),
                       dict(permitSha256=rows[1]['permitSha256']),dict(expired=rows[1]['removed']),
                       dict(completed=rows[0]['completed']+1),dict(unresolved=True),dict(expired=True),
                       dict(elapsed=True),dict(elapsed=-1),dict(elapsed=7200)):
            with self.subTest(change=change),self.assertRaises(PermissionError):
                receipt(170,[rows[0]|change,*rows[1:]])
        with self.assertRaises(PermissionError):receipt(170,rows[::-1])
        with self.assertRaises(PermissionError):receipt(170,[*rows,rows[0]])

    def test_decision_permit_consumption_cooldown_and_crash_fence(self):
        import decision_case as guard
        grant_dir=self.root/'volatile';grant_dir.mkdir(mode=0o700)
        scope=dict(journey=guard.KEY,site=self.site,boot=str(uuid.uuid4()),planSha256='a'*64,operation=guard.OPERATION)
        permit=dict(scope,previous='initial',until=self.now+7200)
        for changed in (dict(boot=str(uuid.uuid4())),dict(site=str(uuid.uuid4())),dict(previous='1'*64),
                        dict(operation='admin'),dict(until=self.now+600),dict(until=self.now+7201),dict(ip='other')):
            with self.assertRaises(PermissionError):guard.admit(guard.encode(permit|changed),scope,'initial',self.now)
        path=grant_dir/(guard.KEY+'.json');hold=path.with_suffix('.inflight')
        claims=self.root/'ca-claims';claim=claims/hold.name;last=claim.with_suffix('.last')
        stat,fstat=Path.lstat,os.fstat
        root=owned
        with (patch.object(guard,'SITE',self.root),patch.object(guard,'GRANTS',grant_dir),
              patch.object(Path,'lstat',lambda p:root(stat(p))),patch.object(os,'fstat',lambda fd:root(fstat(fd))),
              patch.object(guard,'scope',return_value=scope),patch.object(guard,'clear',return_value='b'*64) as clear,
              patch.object(guard,'exercise') as exercise,patch.object(guard.time,'time',return_value=self.now) as clock):
            def apply(seconds,cid):
                self.assertEqual((seconds,cid),(360,'b'*64))
                self.assertTrue(hold.exists() and claim.exists() and not path.exists())
                self.assertEqual(json.loads(claim.read_bytes())['permitSha256'],guard.digest(hold.read_bytes()))
                return dict(expired=2,removed=1,denied=403)
            exercise.side_effect=apply
            guard.publish(path,permit,0o400)
            guard.run()
            self.assertFalse(list(grant_dir.iterdir()))
            self.assertEqual(list(claims.iterdir()),[last])
            prior=guard.digest(last.read_bytes())
            guard.publish(path,permit,0o400)
            with self.assertRaises(PermissionError):guard.run()
            clock.return_value=self.now+3601
            with self.assertRaises(PermissionError):guard.run()  # correct interval, stale permit
            path.unlink();guard.publish(path,dict(permit,previous=prior),0o400)
            self.assertEqual((exercise.call_count,clear.call_count),(1,2))
            exercise.side_effect=TimeoutError
            with self.assertRaises(TimeoutError):guard.run()
            self.assertTrue(hold.exists() and claim.exists() and not path.exists())
            hold.unlink();scope['boot']=str(uuid.uuid4())
            guard.publish(path,dict(permit,previous=prior,boot=scope['boot']),0o400)
            with self.assertRaises(PermissionError):guard.run()
            self.assertEqual(exercise.call_count,2)
            self.assertEqual(guard.digest(last.read_bytes()),prior)

    def test_forgejo_collaboration_requires_all_subjects_and_bounded_repositories(self):
        import collaboration as op
        from contextlib import contextmanager
        boot=self.root/'boot';boot.write_text(str(uuid.uuid4())+'\n')
        ids={name:str(uuid.uuid4()) for name in op.CAST.values()}
        subjects=tuple(ids[name] for name in op.forge.ROLES)
        record=dict(journey=op.KEY,site=self.site,subjects=ids)
        grant=dict(binding=record,boot=boot.read_text().strip(),until=self.now+3500,operation='bounded-collaboration')
        for i,(role,name) in enumerate(op.CAST.items()):
            grant[role]=dict(user=name,subject=ids[name],password=uuid.uuid4().hex,secret=chr(65+i)*32)
        raw=op.c.encode(grant);assessment=str(uuid.uuid4())
        intent=dict(record,assessment=assessment,boot=grant['boot'],started=self.now)
        @contextmanager
        def verified(root,grants,key,admit,observe,**kwargs):
            self.assertEqual(admit(raw),record)
            yield raw
        with (patch.object(op.c,'BOOT',boot),patch.object(op.c,'verified_read',verified),
              patch.object(op.c,'read_private',return_value=(op.c.encode(intent),None)),
              patch.object(op.c,'read_history',return_value=([],None)) as history,
              patch.object(op.forge,'actors',return_value=subjects),patch.object(op.forge,'check') as sql,
              patch.object(op.forge,'verify') as witness):
            for bad in [dict(operation='scheduled'),dict(boot=str(uuid.uuid4())),dict(until=self.now+700),
                        dict(nonmember=grant['owner']),dict(reader=dict(grant['reader'],subject=str(uuid.uuid4())))]:
                with self.assertRaises(PermissionError):op.admit(op.c.encode(grant|bad))
            for tags in (['x'],['0'*12]*2,['%012x'%n for n in range(4)]):
                with self.assertRaises(PermissionError):op.inventory(subjects,tags)
            sql.assert_not_called()
            with op.operation(assessment,self.root) as offered:
                self.assertEqual(offered,raw)
                tag=(self.root/'forgejo-run').read_text();self.assertEqual(tag,op.token(record,intent))
                witness.assert_not_called()
            witness.assert_called_once_with(('sso',subjects,tag))
            history.return_value=([intent]*3,None)
            with self.assertRaises(PermissionError),op.operation(assessment,self.root):self.fail('released fourth write')

    def test_forgejo_issue_read_needs_pinned_storage_accounts_and_real_denial(self):
        import sqlite3
        import forgejo_read as read,forgejo_reader as client,installed
        from unittest.mock import Mock
        units=[dict(name=n) for n in sorted(read.UNITS)]
        rows=[dict(id='forgejo.collaborate',auth='direct'),read.CONTRACT]
        self.assertTrue(read.applicable(units,rows))
        self.assertFalse(read.applicable(units+[dict(name='p0-domain-edge')],rows))
        self.assertFalse(read.applicable(units,[dict(rows[0],auth='sso')]))
        for option in ('sibling','assignment','fresh','mail','workplace'):
            with self.assertRaises(PermissionError),installed.transport(forgejo=True,**{option:True}):pass
        plan=Mock();plan.read_bytes.return_value=json.dumps(dict(schema=1,units=units,functional=rows)).encode()
        site=str(uuid.uuid4());tag='0123456789abcdef'
        with patch.multiple(read,PLAN=plan,site_id=lambda *_:site):
            pin=dict(read.scope(),subjects=[11,12,13],repository=21,issue=32,tag=tag)
            grant=dict(binding=pin,until=int(time.time())+3600,reader='a'*40,outsider='b'*40)
            self.assertEqual(read.admit(json.dumps(grant)),pin)
            for change in (dict(subjects=[11,12,12]),dict(subjects=[True,12,13]),dict(repository=0),dict(tag=tag+'!'),
                           dict(issue='32'),dict(site=str(uuid.uuid4())),dict(extra=0)):
                with self.assertRaises(PermissionError):read.admit(json.dumps(dict(grant,binding=pin|change)))
            for change in (dict(outsider=grant['reader']),dict(until=0),dict(reader='x\ny'),dict(extra=1)):
                with self.assertRaises(PermissionError):read.admit(json.dumps(grant|change))
            db=sqlite3.connect(':memory:');self.addCleanup(db.close)
            db.executescript(f'''ATTACH ':memory:' AS public;
                CREATE TABLE public.user(id,name,type,is_admin,is_active);
                INSERT INTO public.user VALUES(11,'cafjpublisher',0,0,1),(12,'cafjreader',0,0,1),(13,'cafjdenied',0,0,1);
                CREATE TABLE public.access_token(uid,scope);
                INSERT INTO public.access_token VALUES (12,'read:issue,read:user'),(13,'read:user,read:issue');
                CREATE TABLE public.org_user(uid);
                CREATE TABLE public.repository(id,name,owner_id,is_private,is_fork,is_mirror);
                INSERT INTO public.repository VALUES(21,'ca-review-{tag}',11,1,0,0);
                CREATE TABLE public.collaboration(repo_id,user_id,mode);
                INSERT INTO public.collaboration VALUES(21,12,1);
                CREATE TABLE public.issue(id,repo_id,"index",is_pull,is_closed,poster_id,name,content);
                INSERT INTO public.issue VALUES(32,21,1,0,0,11,'P0 CA review {tag}','');
                CREATE TABLE public.comment(issue_id,type);''')
            def query(sql):
                if db.execute(sql).fetchone()!=(1,):raise RuntimeError('mismatch')
            with (patch.object(read,'check',query),patch.object(read.sp,'check_output',return_value='labowner'),
                  patch.object(read.cache_read,'private_container',side_effect=lambda i,a,n,nets:n)):
                self.assertEqual(set(read.observe(pin)),read.UNITS)
                for sql in ['UPDATE public.user SET is_admin=1 WHERE id=12',"UPDATE public.access_token SET scope='all'",
                            'INSERT INTO public.org_user VALUES(13)','UPDATE public.repository SET is_private=0',
                            'UPDATE public.collaboration SET mode=2','INSERT INTO public.collaboration VALUES(21,13,1)',
                            'UPDATE public.issue SET id=33','INSERT INTO public.comment VALUES(32,0)']:
                    db.execute(sql)
                    with self.assertRaises(RuntimeError):read.observe(pin)
                    db.rollback()
            with patch.object(read,'register') as register:
                read.enroll(pin);self.assertEqual(register.call_args.args[2:4],(read.KEY,pin))
        user=lambda n:dict(login=read.NAMES[n],id=pin['subjects'][n],is_admin=False)
        issue=dict(id=32,number=1,state='open',title='P0 CA review '+tag,body='',comments=0,user=user(0),
                   repository=dict(id=21,full_name='cafjpublisher/ca-review-'+tag))
        sequence=[(200,user(1)),(200,issue),(200,user(2)),(404,dict(message='Not Found',errors=[]))]
        request=Mock(side_effect=sequence);client.exercise(grant,request)
        self.assertEqual([c.args[0] for c in request.call_args_list],['user','repos/cafjpublisher/ca-review-'+tag+'/issues/1']*2)
        self.assertEqual([c.args[1] for c in request.call_args_list],[grant['reader']]*2+[grant['outsider']]*2)
        for index,reply in [(0,(200,user(2))),(1,(200,dict(issue,id=33))),(2,(401,{})),(3,(403,{})),
                            (3,(404,dict(message=tag))),(3,(200,issue)),
                            (3,(404,dict(message='Not Found',errors=['details']))),
                            (3,(404,dict(message='Not Found',errors=[],url=tag)))]:
            bad=sequence.copy();bad[index]=reply;request=Mock(side_effect=bad)
            with self.assertRaises(PermissionError):client.exercise(grant,request)
            self.assertEqual(request.call_count,index+1)

    def test_guard_finalization_needs_committed_result_and_independent_approval(self):
        import decision_case as guard
        stat,fstat=Path.lstat,os.fstat
        scope=dict(journey=guard.KEY,site=self.site,boot=str(uuid.uuid4()),planSha256='a'*64,operation=guard.OPERATION)
        grants=self.root/'grants';grants.mkdir(mode=0o700)
        claims=self.root/'ca-claims';claim=claims/(guard.KEY+'.inflight');last=claims/(guard.KEY+'.last')
        pending=claims/(guard.KEY+'.pending');hold=grants/claim.name;path=grants/(guard.KEY+'.json')
        with (patch.object(guard,'SITE',self.root),patch.object(guard,'GRANTS',grants),
              patch.object(Path,'lstat',lambda p:owned(stat(p))),patch.object(os,'fstat',lambda fd:owned(fstat(fd))),
              patch.object(guard,'scope',return_value=scope),patch.object(guard,'clear',return_value='b'*64) as clear,
              patch.object(guard,'exercise',return_value=dict(expired=12,removed=11,denied=401)) as exercise,
              patch.object(guard.time,'time',return_value=self.now)):
            guard.publish(path,dict(scope,previous='initial',until=self.now+7200),0o400)
            with patch.object(guard,'sync',side_effect=InterruptedError),self.assertRaises(InterruptedError):guard.run()
            self.assertTrue(claim.is_file() and hold.is_file() and last.is_file())
            approved=dict(scope,operation='finish-committed-guard',until=self.now+90,
                          intentSha256=guard.digest(claim.read_bytes()),receiptSha256=guard.digest(last.read_bytes()))
            def finish(**changes):guard.reconcile(guard.encode(dict(approved,**changes)))
            for changes in [dict(boot=str(uuid.uuid4())),dict(until=self.now),dict(until=self.now+301),dict(extra=True),
                            dict(operation=guard.OPERATION),dict(receiptSha256='d'*64),dict(intentSha256='d'*64)]:
                with self.assertRaises(PermissionError):finish(**changes)
            for collision in (pending,path):
                collision.touch()
                with self.assertRaises(PermissionError):finish()
                collision.unlink()
            old=claim.read_bytes();claim.write_bytes(guard.encode(json.loads(old)|dict(started=self.now-1)))
            with self.assertRaises(PermissionError):finish(intentSha256=guard.digest(claim.read_bytes()))
            claim.write_bytes(old)
            clear.side_effect=PermissionError
            with self.assertRaises(PermissionError):finish()
            self.assertTrue(claim.is_file() and hold.is_file())
            clear.side_effect=None
            with patch.object(guard,'sync',side_effect=InterruptedError),self.assertRaises(InterruptedError):finish()
            with self.assertRaises(PermissionError):finish()  # old receipt approval cannot clear the new record
            self.assertTrue(claim.is_file() and hold.is_file())
            approved['receiptSha256']=guard.digest(last.read_bytes())
            finish()
            self.assertFalse(any(grants.iterdir()));self.assertEqual(list(claims.iterdir()),[last])
            self.assertEqual(json.loads(last.read_bytes())['reconciled'],self.now)
            with self.assertRaises(FileNotFoundError):finish()
            exercise.assert_called_once()

    def test_guard_publication_preserves_fence_on_substitution_or_expiry(self):
        import decision_case as guard
        from contextlib import ExitStack
        stat,fstat=Path.lstat,os.fstat
        scope=dict(journey=guard.KEY,site=self.site,boot=str(uuid.uuid4()),planSha256='a'*64,operation=guard.OPERATION)
        for fault in ('pending','last','held','regrant','expiry','prior','after-unlink','touch-last','touch-held'):
            with self.subTest(fault=fault),ExitStack() as stack:
                site=self.root/fault;site.mkdir(mode=0o700)
                grants=site/'grants';grants.mkdir(mode=0o700)
                claims=site/'ca-claims';claim=claims/(guard.KEY+'.inflight');last=claims/(guard.KEY+'.last')
                hold=grants/claim.name;path=grants/(guard.KEY+'.json')
                stack.enter_context(patch.multiple(guard,SITE=site,GRANTS=grants))
                stack.enter_context(patch.object(Path,'lstat',lambda p:owned(stat(p))))
                stack.enter_context(patch.object(os,'fstat',lambda fd:owned(fstat(fd))))
                stack.enter_context(patch.object(guard,'scope',return_value=scope))
                stack.enter_context(patch.object(guard,'clear',return_value='b'*64))
                exercise=stack.enter_context(patch.object(guard,'exercise',return_value=dict(expired=1,removed=2,denied=403)))
                clock=stack.enter_context(patch.object(guard.time,'time',return_value=self.now))
                publish,unlink=guard.publish,Path.unlink
                permit=dict(scope,previous='initial',until=self.now+7200)
                publish(path,permit,0o400)
                def substitute(p):
                    copy=p.with_suffix('.other');copy.write_bytes(p.read_bytes());copy.chmod(0o400);copy.replace(p)
                def stage(p,*args,**kw):
                    meta=publish(p,*args,**kw)
                    if p.suffix=='.pending':
                        if fault=='pending':substitute(p)
                        if fault=='prior':publish(last,{'other':True},0o400)
                    return meta
                def synced(_):
                    if fault in ('touch-last','touch-held'):os.utime(last if fault=='touch-last' else hold,ns=(1,1))
                    if fault=='last':substitute(last)
                    if fault=='held':substitute(hold)
                    if fault=='regrant':publish(path,permit,0o400)
                    if fault=='expiry':clock.return_value=permit['until']
                def remove(p):
                    unlink(p)
                    if p==hold and fault=='after-unlink':substitute(last)
                stack.enter_context(patch.object(guard,'publish',side_effect=stage))
                stack.enter_context(patch.object(guard,'sync',side_effect=synced))
                stack.enter_context(patch.object(Path,'unlink',remove))
                with self.assertRaises(PermissionError):guard.run()
                self.assertTrue(claim.is_file())
                self.assertEqual(hold.exists(),fault!='after-unlink')
                if fault=='prior':self.assertEqual(json.loads(last.read_bytes()),{'other':True})
                if fault=='pending':self.assertFalse(last.exists())
                with self.assertRaises(PermissionError):guard.run()
                exercise.assert_called_once()

    def test_home_requires_distinct_nonadmins_and_exact_recorder_reset(self):
        import home_case as h
        from contextlib import nullcontext
        users=[];auth=dict(users=[],credentials=[])
        for role,name in h.CAST.items():
            sub=str(uuid.uuid4());users.append(dict(username=name,id=sub))
            uid=uuid.uuid4().hex
            auth['users'].append(dict(name='House web '+name[7:],id=uid,is_owner=False,is_active=True,
                                      system_generated=False,group_ids=['system-users']))
            digest=h.c.digest(('https://auth.p0.home.arpa/realms/p0v3.'+sub).encode())
            auth['credentials'].append(dict(user_id=uid,auth_provider_type='auth_oidc',auth_provider_id='default',data=dict(sub=digest)))
        with self.assertRaises(PermissionError):h.bindings(users,auth)
        auth['credentials'].pop();auth['users'].pop()
        self.assertEqual(h.bindings(users,auth)['owner']['id'],auth['users'][0]['id'])
        _,phone,hall,lamp=h.household(h.PHONE)
        self.assertTrue(set(phone.values()).isdisjoint(h.CAST.values()))
        with self.assertRaises(PermissionError):h.household('other')
        boot=self.root/'phone-boot';boot.write_text(str(uuid.uuid4())+'\n')
        people={r:dict(sub=str(uuid.uuid4())) for r in phone}
        grant=dict(binding=dict(journey=h.PHONE,people=people),boot=boot.read_text().strip(),
                   operation='pair-phone-once',until=4000)
        for i,(role,user) in enumerate(phone.items()):
            grant[role]=dict(user=user,subject=people[role]['sub'],password=uuid.uuid4().hex,secret=chr(65+i)*32)
        with patch.object(h.c,'BOOT',boot),patch.object(h.time,'time',return_value=1000):
            self.assertEqual(h.admit(h.c.encode(grant),key=h.PHONE),grant['binding'])
            from android_template import Template
            import contextlib
            claims=self.root/'ca-claims';claims.mkdir()
            grants=self.root/'grants';grants.mkdir()
            template=Template(contextlib.ExitStack(),full=True);template.master=self.root/'master'
            raw=h.c.encode(grant);held=grants/(h.PHONE+'.inflight')
            held.write_bytes(raw);home=self.root/'client';home.mkdir();(home/'grant.json').write_bytes(raw)
            pin=claims/(h.PHONE+'.actors');pin.write_bytes(h.c.encode(grant['binding']))
            intent=dict(grant['binding'],boot=grant['boot'],started=999,assessment=str(uuid.uuid4()))
            fence=claims/held.name;fence.write_bytes(h.c.encode(intent))
            def read(path,*args,**kwargs):return path.read_bytes(),path.stat()
            with (patch.object(h.c,'SITE',self.root),patch.object(h.c,'GRANTS',grants),
                  patch.object(h.c,'read_private',side_effect=read)):
                for path in (pin,home/'grant.json'):
                    saved=path.read_bytes();path.write_bytes(b'{}')
                    with self.assertRaises(PermissionError):h.check_pairing(home,template)
                    path.write_bytes(saved)
                for path in (claims/(h.PHONE+'.reads'),claims/(h.PHONE+'.enrolling'),grants/(h.PHONE+'.json')):
                    path.touch()
                    with self.assertRaises(PermissionError):h.check_pairing(home,template)
                    path.unlink()
                h.check_pairing(home,template)
                with self.assertRaises(PermissionError):h.check_pairing(home,template)
            with self.assertRaises(PermissionError):h.admit(h.c.encode(grant))
            for bad in [dict(until=2800),dict(until=4601),dict(boot=str(uuid.uuid4())),dict(operation='scheduled'),
                        dict(reader=dict(grant['reader'],user=h.CAST['reader']))]:
                with self.assertRaises(PermissionError):h.admit(h.c.encode(grant|bad),key=h.PHONE)
        paired=[dict(u,username=phone[r]) for r,u in zip(h.CAST,users,strict=True)]
        with self.assertRaises(PermissionError):h.bindings(paired,auth,h.PHONE)
        native=[dict(u,name=u['name'].replace('web','phone')) for u in auth['users']]
        self.assertEqual(h.bindings(paired,dict(auth,users=native),h.PHONE)['reader']['id'],native[1]['id'])
        with patch.object(h.sp,'check_output',return_value=f'2|{lamp}|off\n1|{hall}|off\n'.encode()):
            self.assertEqual(h.ready(key=h.PHONE),2)
            with self.assertRaises(PermissionError):h.ready()
        auth['users'][1]['group_ids']=['system-admin']
        with self.assertRaises(PermissionError):h.bindings(users,auth)
        rows=[(1,h.HALL,'on'),(2,h.LAMP,'on'),(3,h.HALL,'off'),(4,h.LAMP,'off')]
        for result in (rows,rows[::-1],rows+[rows[0]],rows[1:],rows[:-1]):
            with (patch.object(h.c,'verified_read',return_value=nullcontext(b'grant')),
                  patch.object(h,'ready',side_effect=[0,4]),patch.object(h,'history',return_value=result),
                  patch.object(h.time,'monotonic',side_effect=[0,31])):
                with self.assertRaises(PermissionError) if result!=rows else nullcontext():
                    with h.operation('challenge') as raw:self.assertEqual(raw,b'grant')

    def test_hourly_observer_requires_both_original_completions_and_fresh_challenges(self):
        import ca_custody as custody
        from types import SimpleNamespace
        observer=(HERE.parents[1]/'image/tests/assurance-observer.sh').read_text()
        body=observer.split('verify_read() {',1)[1].split("<<'PY'\n",1)[1].split('\nPY\n',1)[0]
        run=self.root/'run';site=self.root/'var/lib/p0';claims=site/'ca-claims'
        for name in ('run/p0-ca-grants','run/p0-metrics','var/lib/p0/ca-claims','usr/share/p0','proc/sys/kernel/random'):
            (self.root/name).mkdir(parents=True)
        boot=str(uuid.uuid4());boot_bytes=(boot+'\n').encode()
        (self.root/'proc/sys/kernel/random/boot_id').write_bytes(boot_bytes)
        (site/'site-id').write_text(self.site+'\n');(self.root/'usr/share/p0/assurance.json').write_bytes(b'original plan')
        keys=sorted(commission.METRICS)
        checks=dict.fromkeys([*keys,'provider.keycloak-auth-gateway','prometheus.api-window','node-exporter.target'],'passed')
        checks.update({'postgres.binding-'+db:'passed' for db in ('firefly','forgejo','keycloak','mastodon','planka','wikijs')})
        (run/'p0-metrics/assurance.prom').write_text(''.join('p0_ca_result{check="'+key+'",status="passed"} 1\n' for key in checks))
        def assess(count,change=None):
            reports=[dict(timestamp=self.now+index*3600,planSha256=self.grant['planSha256'],checks=checks) for index in range(count)]
            lines=[json.dumps(report).encode() for report in reports]
            (run/'p0-ca.json').write_bytes(lines[-1]);(run/'p0-ca-history.jsonl').write_bytes(b'\n'.join(lines)+b'\n')
            (site/'ca-history.jsonl').write_bytes(b''.join(custody.encode(dict(report=row,bootSha256=custody.digest(boot_bytes),
                    siteSha256=custody.digest((self.site+'\n').encode()))) for row in reports))
            for key in keys:
                grant=dict(self.grant,journey=key,until=self.now+7200)
                (run/'p0-ca-grants'/(key+'.json')).write_bytes(custody.encode(grant))
                pin=claims/(key+'.actors');binding=grants.binding(grant);pin.write_bytes(custody.encode(binding))
                rows=[]
                for index,report in enumerate(reports):
                    challenge=ids[key][index]
                    if change=='shared' and index==1:challenge=ids[keys[0]][1]
                    if change=='reused' and index==1:challenge=ids[key][0]
                    if change=='changed' and index==0:challenge=str(uuid.uuid4())
                    row=dict(started=report['timestamp'],completed=report['timestamp']+1,boot=boot,assessment=challenge)
                    row['intentSha256']=custody.digest(custody.encode(custody.read_intent(binding,row)))
                    rows.append(row)
                receipt=pin.with_suffix('.reads')
                receipt.write_bytes(custody.encode(dict(actorsSha256=custody.digest(pin.read_bytes()),completions=rows)))
            args=['-',str(self.now),'hourly',custody.digest(lines[0]) if count==2 else '','returning-metrics',first]
            def local(path):return self.root/str(path).lstrip('/')
            def root_stat(path):
                info=path.stat(follow_symlinks=False)
                return SimpleNamespace(st_uid=0,st_mode=0o100400,st_nlink=1,st_size=info.st_size)
            with patch('pathlib.Path',side_effect=local),patch.object(Path,'lstat',root_stat),patch.object(sys,'argv',args):
                exec(compile(body,'assurance-observer:verify_read','exec'),{})
        ids={key:[str(uuid.uuid4()),str(uuid.uuid4())] for key in keys}
        first='';assess(1)
        first=custody.digest(b''.join(path.read_bytes() for path in sorted(claims.glob('*.reads'))))
        assess(2)
        for fault in ('shared','reused','changed'):
            with self.subTest(fault=fault),self.assertRaises(AssertionError):assess(2,fault)

    def test_social_requires_one_bound_reply_and_direct_media(self):
        import social_case as op
        self.assertIn(op.KEY,commission.NO_TIMER)
        native={n:dict(id=str(i+1)) for i,n in enumerate(list(op.CAST.values())[:3])}
        record=dict(native=native);tag='aabbccddeeff'
        post=['101','1',None,True,True,['2'],[True]]
        reply=['102','2','101',True,True,['1'],None]
        with patch.object(op,'query') as sql:
            sql.return_value=[post,reply];op.inventory(record,tag)
            with self.assertRaises(PermissionError):op.inventory(record)
            for index,value in enumerate(('101','3','100',False,False,['1','3'],[True])):
                wrong=reply.copy();wrong[index]=value;sql.return_value=[post,wrong]
                with self.assertRaises(PermissionError):op.inventory(record,tag)
            for bad in ([post],[post,reply,reply],[post[:-1]+[[False]],reply],[reply,post]):
                sql.return_value=bad
                with self.assertRaises(PermissionError):op.inventory(record,tag)
            sql.return_value=[];op.inventory(record)

    def test_terminal_requires_isolation_and_boot_bound_grant(self):
        import transfer_case as terminal
        boot=terminal.c.BOOT.read_text().strip()
        roles={k:dict(self.grant[k],user=name) for k,name in terminal.CAST.items()}
        record=dict(journey=terminal.KEY,subjects=[a['subject'] for a in roles.values()])
        data=dict(roles,binding=record,operation='isolated-tags-once',boot=boot,until=self.now+1000)
        with patch.object(terminal.time,'time',return_value=self.now):
            self.assertEqual(terminal.admit(json.dumps(data)),record)
            for changes in (dict(boot=str(uuid.uuid4())),dict(operation='hourly'),dict(until=self.now+600),
                            dict(until=self.now+3601),dict(owner=data['outsider']),dict(native='unexpected')):
                with self.assertRaises(PermissionError):terminal.admit(json.dumps(dict(data,**changes)))
        net=self.root/'class/net';(net/'lo').mkdir(parents=True)
        device=self.root/'bus/virtio/devices/virtio0/device';device.parent.mkdir(parents=True)
        device.write_text('0x00000002')
        with (patch.object(terminal.sp,'check_output',return_value='p0-appliance.service enabled') as units,
              patch.object(terminal.cache_read,'private_container',side_effect=['client','session']) as check,
              patch.object(terminal.os.path,'lexists',return_value=False)):
            self.assertEqual(terminal.isolated(self.root),['client','session'])
            self.assertEqual(check.call_count,2)
            for marker in (net/'lo/device',net/'ca-sfu'):
                marker.touch()
                with self.assertRaises(PermissionError):terminal.isolated(self.root)
                marker.unlink()
            for code in ('0x00000001','0x00000013'):
                device.write_text(code)
                with self.assertRaises(PermissionError):terminal.isolated(self.root)
            device.write_text('0x00000002')
            for listing in ('','p0-appliance.service enabled\np0-qbt-peer.service enabled'):
                units.return_value=listing
                with self.assertRaises(PermissionError):terminal.isolated(self.root)
            self.assertEqual(check.call_count,2)

    def test_timer_cut_single_use(self):
        for full in (False,True):
            with self.subTest(full=full):self.timer_cut(full)

    def timer_cut(self,full):
        from functools import partial
        transfer=partial(commission.transfer,request='returning-services' if full else 'returning-metrics')
        root=owned
        stat,fstat=Path.lstat,os.fstat
        with tempfile.TemporaryDirectory() as tmp:
            stage,cut,target=[Path(tmp)/x for x in ('stage','cut','target')]
            stage.mkdir(mode=0o700)
            for key in commission.FULL_READS if full else commission.METRICS:
                owner,outsider=grants.FIXTURES[key]
                grant=dict(self.grant,journey=key,owner=dict(self.grant['owner'],user=owner),
                           outsider=dict(self.grant['outsider'],user=outsider))
                path=stage/(key+'.json'); path.write_text(json.dumps(grant));path.chmod(0o400)
            publisher=commission.rss_case
            binding=dict(site=self.site,journey=publisher.KEY)
            if full:
                path=stage/(publisher.KEY+'.json')
                path.write_text(json.dumps(dict(binding=binding,until=self.grant['until'])));path.chmod(0o400)
            with (patch.object(os,'geteuid',return_value=0),patch.object(Path,'lstat',lambda p:root(stat(p))),
                  patch.object(os,'fstat',lambda fd:root(fstat(fd))),patch.object(publisher,'scope',return_value=binding),
                  patch.object(publisher.time,'time',return_value=self.now)):
                other=stage/'ambiguous.inflight';other.touch()
                with self.assertRaises(PermissionError):transfer(stage,cut,self.site,self.now)
                other.unlink()
                with self.assertRaises(PermissionError):commission.transfer(stage,cut,self.site,self.now,request='returning-metrics' if full else 'returning-services')
                transfer(stage,cut,self.site,self.now)
                self.assertFalse(stage.exists())
                with self.assertRaises(PermissionError):transfer(cut,cut,self.site,self.now)
                with self.assertRaises(PermissionError):transfer(cut,target,self.site,self.now+2400)
                self.assertFalse(target.exists())
                with self.assertRaises(FileExistsError):transfer(cut,target,self.site,self.now)
                transfer(cut,stage,self.site,self.now+500)
                self.assertEqual(json.loads((stage/(self.key+'.json')).read_bytes()),self.fixture)
                self.assertFalse(cut.exists())

    def test_media_phone_server_devices_require_native_retirement(self):
        import media_case as media,sqlite3
        from contextlib import closing
        directory=self.root/'volumes/jellyfin-config/data';directory.mkdir(parents=True)
        dbfile=directory/'jellyfin.db';viewer,visitor=str(uuid.uuid4()),str(uuid.uuid4())
        record=dict(journey=media.PHONE,people=dict(viewerNative=viewer,visitorNative=visitor))
        with patch.object(media.c,'SITE',self.root),closing(sqlite3.connect(dbfile,isolation_level=None)) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
            db.executescript('CREATE TABLE Users(Id TEXT PRIMARY KEY,Username TEXT);CREATE TABLE Devices(UserId TEXT,DeviceId TEXT);')
            db.executemany('INSERT INTO Users VALUES (?,?)',[(viewer.upper(),'p0-media-phone-viewer'),(visitor,'p0-media-phone-visitor')])
            media.phone_devices(record)
            with self.assertRaises(PermissionError):media.phone_devices(record,paired=True)
            db.execute('INSERT INTO Devices VALUES (?,?)',(viewer.upper(),'synthetic'))
            media.phone_devices(record,paired=True)
            with self.assertRaises(PermissionError):media.phone_devices(record)
            db.execute('INSERT INTO Devices VALUES (?,?)',(visitor,'unrelated'))
            with self.assertRaises(PermissionError):media.phone_devices(record,paired=True)
            db.execute('DELETE FROM Devices');media.phone_devices(record)
            with self.assertRaises(PermissionError):media.phone_devices(dict(record,journey=media.KEY))
            db.execute("UPDATE Users SET Username='p0-media-web-viewer' WHERE Id=?",(viewer.upper(),))
            with self.assertRaises(PermissionError):media.phone_devices(record)

    def test_media_rejects_cross_library_links_and_unowned_sources(self):
        import media_case as media
        subjects={role:str(uuid.uuid4()) for role in ('owner','web-viewer','web-visitor','phone-viewer','phone-visitor')}
        links={sub:str(uuid.uuid4()) for sub in subjects.values()}
        users=[dict(username='media'+lane+role,groups=[],enabled=True,id=subjects.get(lane+'-'+role,str(uuid.uuid4())))
               for lane in ('web','phone') for role in ('viewer','visitor','excluded')]
        pins=media.people(users,subjects,links)
        phone=media.people(users,subjects,links,key=media.PHONE)
        self.assertTrue(set(pins.values()).isdisjoint(phone.values()))
        self.assertEqual(phone['viewerNative'],links[subjects['phone-viewer']])
        boot=self.root/'media-boot';boot.write_text(str(uuid.uuid4())+'\n')
        grant=dict(binding=dict(journey=media.PHONE,people=phone),boot=boot.read_text().strip(),
                   operation='pair-playback-once',until=4000)
        for i,(role,user) in enumerate(media.household(media.PHONE)[1].items()):
            grant[role]=dict(user=user,subject=phone[media.ROLES[role]],password=uuid.uuid4().hex,secret=chr(65+i)*32)
        with patch.object(media.c,'BOOT',boot),patch.object(media.c,'SITE',self.root),patch.object(media.time,'time',return_value=1000):
            raw=media.c.encode(grant)
            self.assertEqual(media.admit(raw,key=media.PHONE),grant['binding'])
            with self.assertRaises(PermissionError):media.admit(raw)
            for change in (dict(operation='pair-phone-once'),dict(boot=str(uuid.uuid4())),dict(until=3700),
                           dict(reader=dict(grant['reader'],user='mediawebviewer'))):
                with self.assertRaises(PermissionError):media.admit(media.c.encode(grant|change),key=media.PHONE)
            claims=self.root/'ca-claims';claims.mkdir();(claims/(media.PHONE+'.reads')).touch()
            with self.assertRaises(PermissionError):media.admit(raw,key=media.PHONE)
        with self.assertRaises(PermissionError):media.household('unbound')
        self.assertEqual(pins['viewerNative'],links[subjects['web-viewer']])
        for broken in (dict(links,extra=str(uuid.uuid4())),dict(links,**{pins['viewer']:pins['visitorNative']})):
            with self.assertRaises(PermissionError):media.people(users,subjects,broken)
        changed=dict(subjects);changed['web-viewer'],changed['phone-viewer']=changed['phone-viewer'],changed['web-viewer']
        with self.assertRaises(PermissionError):media.people(users,changed,links)
        with self.assertRaises(PermissionError):media.people(users,changed,links,key=media.PHONE)
        root=self.root/'volumes/jellyfin-media/web-clips';root.mkdir(parents=True);clip=root/'Field Clock.mp4'
        with patch.object(media.c,'SITE',self.root):
            clip.write_bytes(b'synthetic')
            self.assertEqual(media.clip(),media.c.digest(b'synthetic'))
            other=root.parent/'phone-clips';other.mkdir();(other/clip.name).write_bytes(b'phone')
            self.assertEqual(media.clip(key=media.PHONE),media.c.digest(b'phone'))
            copy=self.root/'other';copy.hardlink_to(clip)
            with self.assertRaises(PermissionError):media.clip()
            clip.unlink();clip.symlink_to(copy)
            with self.assertRaises(OSError):media.clip()
            self.assertEqual(copy.read_bytes(),b'synthetic')

    def test_read_custody_rechecks_before_release_and_after_authentication(self):
        import ca_custody as custody
        stat,fstat=Path.lstat,os.fstat
        for fault in ('grant','pin','retouched-pin','retouched-grant','deadline','early-clock','expiry','clock','resource','intent','substitute','retouched-intent'):
            with (self.subTest(fault=fault),tempfile.TemporaryDirectory() as tmp,
                  patch.object(Path,'lstat',lambda p:owned(stat(p))),patch.object(os,'fstat',lambda fd:owned(fstat(fd))),
                  patch.object(custody.time,'time',return_value=self.now) as clock):
                root=Path(tmp);runtime=root/'runtime';runtime.mkdir(mode=0o700)
                key='donetick.read-assignment';path=runtime/(key+'.json')
                record=dict(journey=key,subjects=[2,3],assignment={'id':10})
                custody.register(root,runtime,key,record,lambda:None)
                pin=root/'ca-claims'/(key+'.actors')
                custody.publish(path,dict(binding=record,until=self.now+900),0o400)
                released=False
                def admission(raw):
                    grant=json.loads(raw)
                    if grant['until']<=clock()+600:raise PermissionError
                    return grant['binding']
                def observe(_):
                    if fault=='pin':
                        pin.rename(pin.with_suffix('.old'));custody.publish(pin,record,0o400)
                    if fault in ('retouched-grant','retouched-pin'):
                        os.utime(path if fault=='retouched-grant' else pin,ns=(1,1))
                    if fault=='grant':
                        path.chmod(0o600);path.write_bytes(b'{}');path.chmod(0o400)
                    if fault=='deadline':clock.return_value=self.now+300
                    if fault=='early-clock':clock.return_value=self.now-1
                    return released and fault=='resource'
                with self.assertRaises(PermissionError),custody.verified_read(root,runtime,key,admission,observe):
                    released=True
                    if fault=='expiry':clock.return_value=self.now+900
                    if fault=='clock':clock.return_value=self.now-1
                    claim=pin.with_suffix('.inflight')
                    if fault=='intent':claim.write_bytes(b'{}')
                    if fault=='retouched-intent':os.utime(claim,ns=(1,1))
                    if fault=='substitute':
                        previous=claim.rename(claim.with_suffix('.old'))
                        custody.publish(claim,json.loads(previous.read_bytes()),0o600)
                self.assertEqual(released,fault in ('expiry','clock','resource','intent','substitute','retouched-intent'))
                self.assertTrue(pin.with_suffix('.inflight').exists())
                self.assertFalse(path.exists())

    def test_read_restoration_never_unfences_changed_grant_or_publication(self):
        import ca_custody as c
        stat,fstat,link=Path.lstat,os.fstat,os.link
        for fault in ('held','restored','receipt','pending','expiry'):
            with (self.subTest(fault=fault),tempfile.TemporaryDirectory() as tmp,
                  patch.object(Path,'lstat',lambda p:owned(stat(p))),patch.object(os,'fstat',lambda fd:owned(fstat(fd))),
                  patch.object(c.time,'time',return_value=self.now) as clock):
                root=Path(tmp);runtime=root/'runtime';runtime.mkdir(mode=0o700)
                record=dict(journey=self.key,site=self.site)
                c.register(root,runtime,self.key,record,lambda:None)
                path=runtime/(self.key+'.json');hold=runtime/(self.key+'.inflight')
                receipt=root/'ca-claims'/(self.key+'.reads')
                c.publish(path,dict(binding=record,until=self.now+900),0o400)
                def substitute(src,dest,**kw):
                    link(src,dest,**kw)
                    if dest!=path:return
                    if fault=='expiry':clock.return_value=self.now+900
                    elif fault=='pending':receipt.with_suffix('.reads.pending').touch()
                    else:
                        target={'restored':path,'held':hold,'receipt':receipt}[fault]
                        copy=target.with_suffix('.new');copy.write_bytes(target.read_bytes())
                        copy.chmod(0o400);copy.replace(target)
                def read():return c.verified_read(root,runtime,self.key,lambda _:record,lambda _:None)
                released=[]
                with patch.object(os,'link',side_effect=substitute),self.assertRaises(PermissionError),read():
                    released.append(True)
                self.assertEqual(released,[True])
                self.assertTrue(receipt.with_suffix('.inflight').is_file())
                with self.assertRaises(PermissionError),read():self.fail('replayed uncertain authentication')

    def test_read_window_and_approved_interrupted_finalization(self):
        import ca_custody as c
        stat,fstat=Path.lstat,os.fstat
        with (tempfile.TemporaryDirectory() as tmp,patch.object(Path,'lstat',lambda p:owned(stat(p))),
              patch.object(os,'fstat',lambda fd:owned(fstat(fd))),patch.object(c.time,'time',return_value=self.now) as clock):
            root=Path(tmp);runtime=root/'runtime';runtime.mkdir(mode=0o700)
            key=self.key;path=runtime/(key+'.json');claims=root/'ca-claims'
            receipt=claims/(key+'.reads');pending=claims/(key+'.reads.pending');claim=claims/(key+'.inflight')
            plan=root/'plan';plan.write_bytes(b'plan')
            record=dict(journey=key,site=self.site,planSha256=c.digest(plan.read_bytes()),subjects=[str(uuid.uuid4()) for _ in range(2)])
            c.register(root,runtime,key,record,lambda:None)
            c.publish(path,dict(binding=record,secret='never-store',until=self.now+5000),0o400)
            def read(challenge=None):
                return c.verified_read(root,runtime,key,lambda raw:json.loads(raw)['binding'],lambda _:None,assessment=challenge)
            challenge=str(uuid.uuid4())
            with read(challenge) as raw:self.assertNotIn(challenge.encode(),raw)
            first=json.loads(receipt.read_bytes())['completions'][0]
            self.assertEqual(first['assessment'],challenge)
            for invalid in (challenge,'not-a-challenge',str(uuid.UUID(int=0))):
                with self.assertRaises((ValueError,PermissionError)),read(invalid):self.fail('stale challenge released grant')
                self.assertTrue(path.exists());self.assertFalse(claim.exists())
            rows=[first]
            for _ in range(167):
                row=dict(first,assessment=str(uuid.uuid4()))
                row['intentSha256']=c.digest(c.encode(c.read_intent(record,row)));rows.append(row)
            c.save_reads(receipt,record,c.read_history(receipt,record,clock()),rows,clock(),lambda:None)
            pending.touch()
            with self.assertRaises(PermissionError),read():self.fail('pending publication reused')
            pending.unlink()
            for changed in ([first,first],rows+[first],[dict(first,completed=True)],[dict(first,actor='another')],
                            [dict(first,intentSha256='0'*64)],[dict(first,reconciled=self.now+1)]):
                with self.assertRaises(PermissionError):c.validate_reads(record,changed,clock())
            with self.assertRaises(PermissionError):c.read_history(receipt,dict(record,site=str(uuid.uuid4())),clock())
            clock.return_value+=1
            def interrupt(src,dest,**kwargs):
                if src==path:return link(src,dest,**kwargs)
                raise OSError('cut after committed result')
            link=os.link
            with patch.object(os,'link',side_effect=interrupt),self.assertRaises(OSError),read():pass
            body=receipt.read_bytes();latest=json.loads(body)['completions']
            self.assertEqual(latest[:-1],rows[1:]);self.assertNotIn(b'never-store',body+claim.read_bytes())
            self.assertEqual(latest[-1]['intentSha256'],c.digest(claim.read_bytes()))
            self.assertTrue(claim.exists());self.assertFalse(path.exists())
            approval=dict(operation='finish-committed-read',journey=key,site=self.site,boot=c.BOOT.read_text().strip(),
                          until=clock()+200,planSha256=record['planSha256'],intentSha256=c.digest(claim.read_bytes()),receiptSha256=c.digest(body))
            identity=root/'site-id';identity.write_text(self.site+'\n');identity.chmod(0o400)
            with (patch.object(c,'SITE',root),patch.object(c,'PLAN',plan),patch.object(c,'GRANTS',runtime),
                  patch.object(c,'PREPARED',identity)):
                with self.assertRaises(PermissionError):c.finish_read(key,approval,lambda _:None)
                path.with_suffix('.inflight').unlink()
                for change in [dict(until=clock()),dict(until=clock()+301),dict(boot=str(uuid.uuid4())),
                               dict(operation='grant'),dict(receiptSha256='1'*64),dict(intentSha256='2'*64)]:
                    with self.assertRaises(PermissionError):c.finish_read(key,dict(approval,**change),lambda _:self.fail())
                with self.assertRaises(PermissionError):c.finish_read(key,approval,lambda _:path.touch())
                self.assertTrue(claim.exists());self.assertEqual(body,receipt.read_bytes());path.unlink()
                for suffix in ('.enrolling','.artifacts.pending','.pending','.reads.pending'):
                    marker=claims/(key+suffix)
                    with self.assertRaises(PermissionError):c.finish_read(key,approval,lambda _:marker.touch())
                    self.assertTrue(claim.exists());self.assertEqual(body,receipt.read_bytes());marker.unlink()
                c.finish_read(key,approval,lambda value:self.assertEqual(value,record))
                self.assertEqual(json.loads(receipt.read_bytes())['completions'][-1],dict(latest[-1],reconciled=clock()))
                self.assertFalse(claim.exists() or pending.exists() or any(runtime.iterdir()))
                with self.assertRaises(FileNotFoundError):c.finish_read(key,approval,lambda _:self.fail())
                with self.assertRaises(PermissionError):c.register(root,runtime,key,record,lambda:None)

    def test_uncertain_login_stays_fenced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original=self.root/'site-id'
            original.write_text(self.site+'\n')
            prepared=root/'prepared'
            prepared.write_bytes(original.read_bytes())
            for identity in (prepared,original):identity.chmod(0o400)
            path = root/(self.key+'.json')
            held = root/(self.key+'.inflight')
            claim=self.root/'ca-claims'/held.name
            path.write_text(json.dumps(self.grant));path.chmod(0o400)
            stat,fstat=Path.lstat,os.fstat
            with (patch.object(grants,'GRANTS',root),patch.object(grants,'PREPARED',prepared),
                  patch.object(Path,'lstat',lambda p:owned(stat(p))),patch.object(os,'fstat',lambda fd:owned(fstat(fd))),
                  patch.object(grants.sp,'check_output',return_value='off') as roster,patch.object(grants,'verify_accounts') as verify):
                record=grants.binding(self.grant)
                with self.assertRaises(PermissionError):grants.enroll(self.key,record)  # grant must not precede enrollment
                with self.assertRaises(FileNotFoundError),grants.grant_for(self.key):self.fail('unpinned login')
                path.unlink()
                for bad in (self.grant,dict(record,planSha256='9'*64),dict(record,site=str(uuid.uuid4())),
                            dict(record,subjects=[record['subjects'][0]]*2),dict(record,secret='foreign')):
                    with self.assertRaises(PermissionError):grants.enroll(self.key,bad)
                verify.assert_not_called()
                grants.enroll(self.key,record)
                pin=self.root/'ca-claims'/(self.key+'.actors')
                self.assertEqual(json.loads(pin.read_bytes()),record)
                self.assertEqual(pin.stat().st_mode,0o100400)
                verify.assert_called_once()
                verify.reset_mock()
                with self.assertRaises(PermissionError):grants.enroll(self.key,record)
                replaced=dict(self.grant,owner=dict(self.grant['owner'],subject=str(uuid.uuid4())))
                path.write_text(json.dumps(replaced));path.chmod(0o400)
                with self.assertRaises(PermissionError),grants.grant_for(self.key):self.fail('replaced actor')
                path.chmod(0o644)
                path.write_text(json.dumps(self.grant))
                with self.assertRaises(PermissionError), grants.grant_for(self.key):self.fail('public grant accepted')
                path.chmod(0o400)
                for suffix in ('.enrolling','.pending','.artifacts.pending','.reads.pending'):
                    marker=pin.with_name(self.key+suffix)
                    marker.symlink_to('missing')
                    with self.assertRaisesRegex(PermissionError,'incomplete enrollment'),grants.grant_for(self.key):
                        self.fail('unresolved publication')
                    self.assertTrue(path.exists() and marker.is_symlink())
                    self.assertFalse(held.exists() or claim.exists())
                    marker.unlink()
                roster.return_value='enrolled'
                with self.assertRaises(PermissionError), grants.grant_for(self.key):self.fail('wrong roster')
                roster.return_value='off'
                prepared.chmod(0o600);prepared.write_text(str(uuid.uuid4())+'\n');prepared.chmod(0o400)
                with self.assertRaises(PermissionError), grants.grant_for(self.key):self.fail('wrong site')
                prepared.chmod(0o600);prepared.write_bytes(original.read_bytes());prepared.chmod(0o400)
                verify.assert_not_called()
                with grants.grant_for(self.key):
                    self.assertTrue(held.exists() and not path.exists())
                    intent=json.loads(claim.read_bytes())
                    self.assertEqual(set(intent),{'site','journey','planSha256','subjects','started','boot','assessment'})
                    self.assertEqual(intent['subjects'],[self.grant[role]['subject'] for role in grants.ROLES])
                self.assertEqual(verify.call_count,2)
                self.assertTrue(path.exists() and not held.exists() and not claim.exists())
                with self.assertRaises(TimeoutError), grants.grant_for(self.key):raise TimeoutError
                self.assertTrue(held.exists() and not path.exists() and claim.exists())
                with self.assertRaises(PermissionError), grants.grant_for(self.key):self.fail('ambiguous login replayed')
                held.unlink()  # reboot lost the volatile copy; an operator redelivers a grant
                path.write_text(json.dumps(self.grant));path.chmod(0o400)
                with self.assertRaises(PermissionError), grants.grant_for(self.key):self.fail('reboot erased intent')
                self.assertEqual(verify.call_count,3)
                path.unlink();pin.unlink()
                with self.assertRaises(PermissionError):grants.enroll(self.key,record)
                self.assertTrue(claim.exists())

    def test_worker_retention_requires_exact_completed_files(self):
        import workspace_case as w
        from types import SimpleNamespace
        root=self.root;runtime=root/'runtime';runtime.mkdir(mode=0o700)
        stat,fstat=Path.lstat,os.fstat
        def user(st):
            return SimpleNamespace(**{**vars(owned(st)),'st_uid':1000})
        def by_path(p):return user(stat(p)) if (root/'volumes') in p.parents else owned(stat(p))
        def by_fd(fd):return user(fstat(fd)) if (root/'volumes') in Path(os.readlink('/proc/self/fd/'+str(fd))).parents else owned(fstat(fd))
        with (patch.object(w.c,'SITE',root),patch.object(w.c,'GRANTS',runtime),patch.object(w,'agents',return_value=['stopped']),
              patch.object(w.issuer,'verify_subjects'),patch.object(Path,'lstat',by_path),patch.object(os,'fstat',by_fd),
              patch.object(w.time,'time',return_value=self.now) as clock):
            for key,cast in w.CAST.items():
                for worker in w.workers(key):
                    home=root/'volumes'/worker
                    (home/'work').mkdir(parents=True);(home/'.p0-hub-state').write_text('stopped\n')
                subjects=[str(uuid.uuid4()) for _ in cast]
                record=dict(site=self.site,journey=key,subjects=subjects,homes=w.stopped(key))
                actors={r:dict(user=name,subject=sub,password=secrets.token_hex(16),secret=letter*32)
                        for (r,name),sub,letter in zip(cast.items(),subjects,'ABC')}
                with patch.object(w,'scope',return_value=record):
                    w.enroll(record);w.c.publish(runtime/(key+'.json'),dict(binding=record,until=self.now+3600,**actors),0o400)
                    for n in range(5):
                        clock.return_value+=2;challenge=str(uuid.uuid4())
                        with w.operation(key,challenge) as raw:
                            self.assertNotIn(challenge,raw.decode());token=json.loads(raw)['nonce']
                            for name,body in w.names(key,token).items():
                                path=root/'volumes'/name
                                if key==w.NOTE:
                                    cell=dict(cell_type='code',source=f'print("field-{token}:", 10 * 17)',execution_count=1,
                                              outputs=[dict(output_type='stream',name='stdout',text=f'field-{token}: 170\n')])
                                    body=json.dumps(dict(cells=[cell]))
                                    with self.assertRaises(ValueError):w.verify_notebook(json.dumps(dict(cells=[dict(cell,execution_count=2)])),token,False)
                                path.write_text(body)
                        self.assertEqual(len(w.inventory(key)),min(n+1,w.KEEP)*len(w.names(key,token)))
                    ordinary=path.parent/'ordinary';ordinary.write_bytes(b'untouched')
                    with self.assertRaises(PermissionError):
                        with w.operation(key,str(uuid.uuid4())):self.fail('unowned workspace released')
                    self.assertEqual(ordinary.read_bytes(),b'untouched')
                    self.assertTrue((root/'ca-claims'/(key+'.inflight')).is_file())
                    self.assertTrue((runtime/(key+'.inflight')).is_file())

    def test_evidence_filter_drops_untrusted_output(self):
        import runpy
        project = runpy.run_path(str(HERE.parents[1]/'image/test-assurance-ovmf.py'))['project']
        prefix = '[   44.559228] p0-cold-observer[4001]: '
        item = 'P0_CA_CASE prometheus.query-window passed'
        self.assertEqual(project(prefix+item),item)
        self.assertIsNone(project(prefix+item+' detail'))
        with patch('builtins.print') as output:
            self.assertIsNone(project(prefix+'P0_CA_CASE untrusted.label passed'))
            self.assertIsNone(project(prefix+'CA Workplace failed: untrusted'))
            self.assertIsNone(project(prefix+'P0_CA_EDGE dns detail'))
            self.assertIsNone(project(prefix+'CA client exit: unit-range detail'))
            self.assertIsNone(project(prefix+'CA gateway boundary: exit fresh-read detail'))
            self.assertIsNone(project(prefix+'CA gateway boundary: exit caller-signin'))
            self.assertIsNone(project(prefix+'CA gateway boundary: untrusted receipt'))
            self.assertIsNone(project(prefix+'P0_CA_RETURN prometheus.query-window failed detail'))
            self.assertIsNone(project(prefix+'P0_CA_RETURN untrusted failed'))
            self.assertIsNone(project(prefix+'P0_CA_RETURN postgres.binding-forgejo failed detail'))
            self.assertIsNone(project(prefix+'P0_CA_RETURN postgres.binding-other failed'))
            self.assertIsNone(project(prefix+'P0_CA_BAO unreviewed'))
            self.assertIsNone(project(prefix+'P0_CA_BAO threshold detail'))
            self.assertIsNone(project(prefix+'P0_CA_DECISION unreviewed'))
            self.assertIsNone(project(prefix+'P0_CA_DECISION claim detail'))
            self.assertIsNone(project(prefix+'P0_CA_INDEX caller 400'))
            self.assertIsNone(project(prefix+'P0_CA_INDEX admin 403 detail'))
            cadence='P0_CA_CADENCE returning '+'a'*64+' '+'b'*64+' 900000000 4500000000'
            self.assertEqual(project(prefix+cadence),cadence)
            self.assertIsNone(project(prefix+cadence+' detail'))
            self.assertIsNone(project(prefix+cadence.rsplit(' ',1)[0]))
            cycle = 'P0_CA_BOOT_READ returning '+'a'*64+' '+'b'*64
            self.assertEqual(project(prefix+cycle),cycle)
            self.assertIsNone(project(prefix+cycle+' detail'))
            self.assertIsNone(project(prefix+cycle[:-1]))
            output.assert_not_called()
            self.assertIsNone(project(prefix+'P0_CA_BOOT waiting untrusted.service'))
            output.assert_called_once_with('Services boot waiting:','unclassified',flush=True)
            self.assertIsNone(project(prefix+'P0_CA_INDEX reader 401'))
            output.assert_called_with('P0_CA_INDEX reader 401',flush=True)
            self.assertIsNone(project(prefix+'P0_CA_BAO threshold'))
            output.assert_called_with('P0_CA_BAO threshold',flush=True)
            self.assertIsNone(project(prefix+'CA Workplace failed: install'))
            output.assert_called_with('CA Workplace failed: install',flush=True)
            self.assertIsNone(project(prefix+'P0_CA_EDGE tls'))
            output.assert_called_with('Returning edge check:','tls',flush=True)
            self.assertIsNone(project(prefix+'CA fresh case failed: client-exit caller-signin'))
            output.assert_called_with('CA phase:','client-exit','caller-signin',flush=True)
            diagnostic='CA gateway boundary: exit returning-query-table'
            self.assertIsNone(project(prefix+diagnostic))
            output.assert_called_with(diagnostic,flush=True)
            self.assertIsNone(project(prefix+'CA fresh case failed: client-exit unreviewed-text'))
            output.assert_called_with('CA phase:','client-exit','unclassified',flush=True)
        self.assertIsNone(project('other: P0_CA_VERIFIED passed'))
        self.assertIsNone(project(prefix+'unstructured log'))
        with patch('builtins.print') as output:
            failure='Canonical observer failed at line 72'
            self.assertIsNone(project(prefix+failure+' detail'))
            output.assert_not_called()
            with self.assertRaises(RuntimeError):project(prefix+failure)
            output.assert_called_once_with(failure,flush=True)
            for unit,safe in [('p0-site-prepare.service','p0-site-prepare.service'),
                              ('untrusted-data.service','unclassified'),('p0-site-prepare.service detail','unclassified')]:
                output.reset_mock()
                with self.assertRaisesRegex(RuntimeError,safe+'$'):project(prefix+'P0_CA_BOOT failed '+unit)
                output.assert_called_once_with('Services failed before CA:',safe,flush=True)

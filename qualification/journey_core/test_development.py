"""Offline boundaries for disposable small-stack client development."""
from contextlib import ExitStack, nullcontext
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE=Path(__file__).resolve().parent
IMAGE=HERE.parents[1]/'image'
sys.path[:0]=[str(HERE),str(IMAGE)]
import ca_stack
import client_entry
import development as dev
import fresh
from journey_registry import binding, behavior, required_cases

QUERY='prometheus.query-window'
CHAT='element.phone-reply'


def approval(key=QUERY,mode='sso',name='web.cjs'):
    return name+'='+hashlib.sha256(dev.target(key,mode,name).read_bytes()).hexdigest()


class Development(unittest.TestCase):
    def test_resolve_reviewed_application_and_sibling_selections(self):
        for case in required_cases(True):
            key=behavior(case,False,binding(case))['id']
            result=ca_stack.resolve(key)
            self.assertEqual((result.client,result.fixture,result.native),(case[1],key,None))
            self.assertTrue(result.selection.is_file())
        for key,mode in ca_stack.LANE_MODES.items():
            app,fixture=ca_stack.LANE_FIXTURES[mode]
            if app=='searxng':
                with self.assertRaises(ValueError):ca_stack.resolve(key)
                continue
            result=ca_stack.resolve(key)
            self.assertEqual((result.native,result.fixture),(app,fixture))
            self.assertEqual(result.mode,'direct' if mode in ca_stack.MIXED_MODES else 'sso')
            with self.assertRaises(ValueError):ca_stack.resolve(key,'sso' if result.mode=='direct' else 'direct')
        self.assertEqual(ca_stack.resolve('workplace.wikijs.publish-revision').selection.name,'stack-native-sso.json')
        self.assertEqual(ca_stack.resolve('workplace.jupyterhub.execute-notebook').selection.parent.name,'jupyter-notebook')
        self.assertEqual(ca_stack.resolve('workplace.stalwart.mail-delivery').selection.parent.name,'mailserver')
        for key in ('integrated','provider.caddy','workplace.private','element.unknown','../../etc.passwd'):
            with self.assertRaises(ValueError):ca_stack.resolve(key)
        stack=ca_stack.resolve(QUERY)
        with tempfile.TemporaryDirectory() as tmp:
            bundle=Path(tmp);auth=bundle/'auth-plan.json'
            auth.write_text(json.dumps(dict(mode='sso',roots=['v3/element/r2'])))
            with self.assertRaises(ValueError):stack.check(bundle)
            refs=ca_stack.read(stack.selection)['fragments']
            auth.write_text(json.dumps(dict(mode='sso',roots=refs,fragments=refs)))
            with patch.object(ca_stack,'projection',return_value={'functional':[]}):
                with self.assertRaises(ValueError):stack.check(bundle)
            with patch.object(ca_stack,'projection',return_value={'functional':[dict(id=QUERY,auth='sso')]}):
                self.assertEqual(stack.check(bundle),refs)

    def test_related_uses_a_reviewed_selection_and_separate_launches(self):
        native='workplace.matrix.encrypted-reply'
        for keys,app in [([QUERY,'node-exporter.scrape-exporter'],'node-exporter'),
                         ([CHAT,'livekit.phone-call'],'livekit'),
                         (['seafile.share-revoke','onlyoffice.coedit'],'seafile')]:
            for order in (keys,keys[::-1]):
                self.assertEqual({s.selection.parent.name for s in ca_stack.related(order)},{app})
        for keys in ([CHAT,QUERY],[CHAT,CHAT],['wikijs.publish-revision','workplace.wikijs.publish-revision'],[]):
            with self.assertRaises(ValueError):ca_stack.related(keys)
        keys=[CHAT,native]
        plans=[ca_stack.describe(k,t) for k,t in zip(keys,ca_stack.related(keys),strict=True)]
        inputs=SimpleNamespace(run=(HERE,'work','a'*64),workplace=(IMAGE,'b'*64),android_image='media',develop=None,warm=False)
        phone,lane=list(ca_stack.commands(inputs,plans))
        self.assertIn('--android-image',phone);self.assertNotIn('--native',phone)
        self.assertIn('--native',lane);self.assertNotIn('--android-image',lane)
        for args in (phone,lane):
            self.assertIn('a'*64,args);self.assertNotIn('--pair-output',args)
        for changes in (dict(android_image=None),dict(workplace=None),dict(develop='x'),dict(warm=True)):
            with self.assertRaises(ValueError):list(ca_stack.commands(SimpleNamespace(**(vars(inputs)|changes)),plans))

    def test_edit_is_bound_to_public_file_digest_and_case(self):
        for key,mode,name in [(QUERY,'sso','web.cjs'),(QUERY,'sso','readback.cjs'),
                              (CHAT,'sso','android.py'),(CHAT,'sso','paired-web.cjs'),('forgejo','native','forgejo.cjs')]:
            with tempfile.TemporaryDirectory() as tmp:
                data=dev.frame(key,mode,approval(key,mode,name))
                self.assertEqual(int.from_bytes(data[:4],'big'),len(data)-4)
                with self.assertRaises(PermissionError):dev.stage(key,mode,data[4:]+b'x',Path(tmp))
                mounts=dev.stage(key,mode,data[4:],Path(tmp))
                source,dest=mounts['driver' if name.endswith('.py') else 'edit']
                self.assertEqual(source.read_bytes(),dev.target(key,mode,name).read_bytes())
                self.assertEqual(source.stat().st_mode&0o777,0o444)
                self.assertEqual(dest.name,'p0_dev_driver.py' if name.endswith('.py') else name)
        for key,mode,name in [(QUERY,'sso','../element/client.cjs'),(QUERY,'sso','fresh.py'),
                              ('forgejo','native','native.cjs'),('searxng','native','searxng.cjs'),
                              (CHAT,'sso','../livekit/phone-web.cjs'),(CHAT,'sso','signed_android.py')]:
            with self.assertRaises(ValueError):dev.target(key,mode,name)
        with self.assertRaises(ValueError):dev.frame(QUERY,'sso','web.cjs='+'0'*64)
        with self.assertRaises(ValueError):dev.Input(CHAT,'sso',approval(CHAT,'sso','android.py'),warm=True)

    def test_no_mixed_authority_or_score(self):
        launch=runpy.run_path(str(IMAGE/'test-assurance-ovmf.py'))['run']
        for extra in [dict(pair=object()),dict(scheduled=True),dict(reboot=True),dict(dev_driver='a'*64),
                      dict(disruptive=True),dict(restore_store=Path('/tmp'))]:
            with self.assertRaisesRegex(RuntimeError,'scoped development'):
                launch(None,None,None,journey=QUERY,develop=approval(),**extra)
        with self.assertRaises(RuntimeError):launch(None,None,None,journey=QUERY,warm=True)
        with self.assertRaises(ValueError):launch(None,None,None,journey='integrated',develop=approval())
        with ExitStack() as cleanup,patch('builtins.print'):
            _,project=dev.Input('forgejo','native',approval('forgejo','native','forgejo.cjs')).connect(cleanup,lambda x:x)
            with self.assertRaises(RuntimeError):project(dev.FINISHED)
            with self.assertRaises(RuntimeError):project('P0-SIBLING passed')
            with self.assertRaises(RuntimeError):project(dev.NEXT)

    def test_private_input_is_bounded_ordered_and_never_replayed(self):
        first=approval();second=approval(name='readback.cjs')
        prefix='[ 5.0] p0-cold-observer[12]: '
        with ExitStack() as cleanup,patch('builtins.print'),tempfile.TemporaryFile() as stream_in,patch.object(sys,'stdin',stream_in):
            stream_in.write((second+'\n\n').encode());stream_in.seek(0)
            stream,project=dev.Input(QUERY,'sso',first,warm=True).connect(cleanup,lambda _:None)
            for event,edit in [(dev.READY,first),(dev.NEXT,second),(dev.NEXT,None)]:
                self.assertIsNone(project(prefix+event))
                data=dev.receive(stream,time.monotonic()+1,optional=event==dev.NEXT)
                self.assertEqual(data,dev.frame(QUERY,'sso',edit)[4:] if edit else None)
            self.assertEqual(project(prefix+dev.FINISHED),dev.FINISHED)
            with self.assertRaises(RuntimeError):project(prefix+dev.NEXT)
        for data,reason in [(bytes(4),ValueError),((dev.LIMIT+161).to_bytes(4,'big'),ValueError),
                            (bytes.fromhex('00000006')+b'abc',EOFError)]:
            left,right=socket.socketpair()
            with left,right:
                left.sendall(data);left.shutdown(socket.SHUT_WR)
                with self.assertRaises(reason):dev.receive(right,time.monotonic()+1)
        left,right=socket.socketpair()
        with left,right,self.assertRaises(TimeoutError):dev.receive(right,time.monotonic())

        for data,error in [(b'',EOFError),(b'partial',EOFError),(b'x'*160,ValueError)]:
            with tempfile.TemporaryFile() as f:
                f.write(data);f.seek(0)
                with self.assertRaises(error):dev.next_edit(f,time.monotonic()+1)
                with self.assertRaises(TimeoutError):dev.next_edit(f,time.monotonic())

    def test_edit_input_is_never_the_qemu_console(self):
        import ovmf_test as vm
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack,patch('builtins.print'):
            work=Path(tmp);memory=Mock();memory.policy.arguments.return_value=[]
            edit,peer=map(stack.enter_context,socket.socketpair())
            stack.enter_context(patch.object(vm.shutil,'copyfile'))
            stack.enter_context(patch.object(vm,'os_drive',return_value='test'))
            stack.enter_context(patch.object(vm,'diagnostics',return_value=[]))
            stack.enter_context(patch.object(vm,'filtered_console',return_value=dev.FINISHED))
            popen=stack.enter_context(patch.object(vm.subprocess,'Popen'))
            kwargs=dict(independent=True,observer_args=('journey','development'),serial_project=lambda _:None,
                        memory_mib=None,elastic=(memory,peer,lambda _:[]),edit_port=edit,
                        public_credentials={'p0-ca-disposable':b'fresh-v1','p0-ca-edit':b'warm'})
            for marker in ('P0_CA_VERIFIED passed','P0_CA_PAIRED '):
                with self.assertRaises(RuntimeError):vm.boot(work,work,work,'edit',marker,'services',**kwargs)
            popen.assert_not_called()
            self.assertEqual(vm.boot(work,work,work,'edit',dev.FINISHED,'services',**kwargs),dev.FINISHED)
            self.assertEqual(popen.call_args.kwargs['stdin'],vm.subprocess.DEVNULL)
            self.assertIn(edit.fileno(),popen.call_args.kwargs['pass_fds'])

    def test_readonly_mount_digest_and_separate_development_transport(self):
        with tempfile.TemporaryDirectory() as directory,ExitStack() as stack:
            root=Path(directory);mount=root/'edit';mount.mkdir()
            edit=dev.stage(QUERY,'sso',dev.frame(QUERY,'sso',approval())[4:],mount)['edit']
            source,dest=edit
            flags=os.ST_NODEV|os.ST_NOEXEC|os.ST_NOSUID|os.ST_RDONLY
            with patch.object(os,'statvfs',return_value=SimpleNamespace(f_flag=flags)) as call:
                pin=approval().split('=')[1];client_entry.check_edit(source,pin)
                with self.assertRaises(PermissionError):client_entry.check_edit(source,'0'*64)
                for bit in (os.ST_NODEV,os.ST_NOEXEC,os.ST_NOSUID,os.ST_RDONLY):
                    call.return_value.f_flag=flags^bit
                    with self.assertRaises(PermissionError):client_entry.check_edit(source,pin)
            for label,value in [('journey',QUERY),('mode','sso'),('edit','warm')]:
                (root/('p0-ca-'+label)).write_text(value)
            stack.enter_context(patch.dict(os.environ,CREDENTIALS_DIRECTORY=directory))
            stack.enter_context(patch.object(dev,'DEVICE',Path('/dev/null')))
            stack.enter_context(patch.object(fresh,'RUN',root))
            stack.enter_context(patch.object(fresh,'client_home',return_value=root))
            stack.enter_context(patch.object(fresh.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=99,pw_gid=99)))
            stack.enter_context(patch.object(fresh,'client_image',return_value='c'*64))
            stack.enter_context(patch.object(fresh,'browser_filter',return_value='--security-opt=seccomp=/test'))
            stack.enter_context(patch.object(fresh.progress,'channels',return_value=nullcontext(([],[3,4]))))
            run=stack.enter_context(patch.object(fresh.progress,'run'))
            cmd=['node',HERE/'gateway-client.cjs','returning',QUERY]
            fresh.launch(cmd,env={},edit=edit,timeout=60)
            args=run.call_args.args[0]
            for flag in ('--network=ns:/run/netns/p0-ca-read','--env=P0_DEV_SHA256='+pin,'--env=P0_DEV_FILE='+str(dest),
                         f'--volume={source}:{dest}:ro,nosuid,nodev,noexec','--read-only','--cap-drop=all'):
                self.assertIn(flag,args)
            self.assertNotIn('--env=PW_CA_FRESH=1',args)
            with self.assertRaises(PermissionError):fresh.launch(cmd,env={},edit=edit,timeout=60,returning=True)
            with self.assertRaises(PermissionError):fresh.launch(cmd,env={'PW_MAIL_PORT':'2993'},edit=edit,timeout=60)
            (root/'p0-ca-edit').write_text('edit')
            with self.assertRaises(PermissionError):fresh.launch(cmd,env={},edit=edit,timeout=60)
            run.assert_called_once()

    def test_returning_session_spends_no_grant_after_expiry_or_uncertainty(self):
        import installed
        spec=ca_stack.scoped_case(QUERY,'sso')[1]
        for event in ('normal','expired','regression','uncertain'):
            with self.subTest(event=event),tempfile.TemporaryDirectory() as directory,ExitStack() as stack:
                home=Path(directory);private=home/'read';private.mkdir();grant=home/'dev-read'
                grant.write_bytes(b'{}');grant.chmod(0o600)
                stack.enter_context(patch.object(installed,'read_home',return_value=nullcontext(private)))
                stack.enter_context(patch.object(dev,'request',side_effect=[nullcontext({'edit':True}),nullcontext(None)]))
                stack.enter_context(patch.object(dev.time,'sleep'))
                stack.enter_context(patch.object(dev.time,'time',side_effect=[100,99 if event=='regression' else 101,131,134]))
                stack.enter_context(patch.object(dev.time,'monotonic',side_effect=[0,900 if event=='expired' else 31,34]))
                launch=Mock(side_effect=TimeoutError if event=='uncertain' else None);receipt=Mock()
                error={'expired':PermissionError,'regression':PermissionError,'uncertain':TimeoutError}.get(event)
                with self.assertRaises(error) if error else nullcontext():
                    dev.repeat(dev.read_grant(home,os.getuid()),QUERY,spec,home,launch,receipt)
                self.assertFalse(grant.exists())
                self.assertEqual(launch.call_count,int(event in ('normal','uncertain')))
                self.assertEqual(receipt.call_count,int(event=='normal'))
                if launch.called:
                    self.assertEqual(launch.call_args.args[0][2:4],['returning',QUERY])
                    self.assertNotIn('PW_MAIL_PORT',launch.call_args.kwargs['env'])
                    self.assertEqual((private/'grant.json').read_bytes(),b'{}')

    def test_development_report_is_not_complete_or_passing(self):
        case,spec=ca_stack.scoped_case(QUERY,'sso')
        row=dict(behavior(case,False,spec),auth='sso')
        gateway=dict(id=fresh.GATEWAY,client='provider',witnesses=['callback','cookie-scope','independent-logout'])
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root=Path(tmp);plan=root/'plan';run=root/'work'
            plan.write_text(json.dumps({'functional':[row,gateway]}))
            for name,data in [('disposable','fresh-v1'),('edit','warm')]: (root/('p0-ca-'+name)).write_text(data)
            def path(name,*args):
                if str(name).startswith('/') and name!=tmp:return root/Path(name).name
                return Path(name,*args)
            (root/'site-id').write_bytes(b'site');(root/'p0-ca-first-boot').write_bytes(b'site')
            with patch.dict(os.environ,CREDENTIALS_DIRECTORY=tmp),patch.object(fresh,'RUN',run), \
                    patch.object(fresh,'PLAN',plan),patch.object(fresh,'Path',side_effect=path), \
                    patch.object(sys,'argv',['fresh.py',QUERY]),patch.object(os,'getuid',return_value=0), \
                    patch.object(fresh.sp,'run'),patch.object(dev,'request',return_value=nullcontext({'edit':('x','y')})), \
                    patch.object(fresh,'scoped') as scoped:
                self.assertEqual(fresh.execute(stack),0)
                scoped.assert_called_once_with(row,edit=('x','y'),warm=True)
                with self.assertRaises(FileExistsError):fresh.execute(stack)
            report=json.loads((run/'report.json').read_bytes())
            self.assertEqual(report['mode'],'development');self.assertFalse(report['complete'])
            self.assertEqual(report['checks'],{QUERY:'observed',fresh.GATEWAY:'observed'})

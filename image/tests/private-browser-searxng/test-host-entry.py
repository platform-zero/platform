"""Offline controls on combined proposal sources. No browser, disk image or site.
The public entry MUST refuse. Below its hold, exercise the actual cycle/isolated
supervisor and both worker CLIs; replace VM/namespace, external owner predecessor,
TLS/IMAP/Playwright and storage I/O, not visitor grants, predicates or results.
No receipt contents, raw messages, tokens or slot bytes written or printed.
"""
import asyncio
import base64
from contextlib import asynccontextmanager, contextmanager, nullcontext, redirect_stdout, redirect_stderr
import importlib.util
import imaplib
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import sys
import tempfile
import time
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[3]
SUITE = ROOT/'qualification'
sys.path.insert(0,str(ROOT/'image'))

def load(path):
    spec=importlib.util.spec_from_file_location(path.stem,path)
    m=importlib.util.module_from_spec(spec); sys.modules[spec.name]=m; spec.loader.exec_module(m); return m

tr=load(ROOT/'image/test-private-browser-transport.py'); case=load(SUITE/'runners/appliance_keycloak_case.py')
app=load(tr.SEARCH_RUNNER); gate=load(SUITE/'scripts/qualified-runner.py')
manifest=SUITE/'cases/manifest.json'
rows=json.loads(manifest.read_bytes()); rows=rows['cases']+rows['applianceCases']
sha=tr.sha; raw=tr.record

def closure(row):
    names={row['runner'], *row.get('runnerFiles',[])}
    if row.get('adapter'): names.add(row['adapter'])
    return sha(''.join(f'{n}\t{sha((SUITE/n).read_bytes())}\n' for n in sorted(names)).encode())

row=next(r for r in rows if (r['serviceId'],r['variant'])==('searxng','BROWSER'))
owner='33333333-3333-4333-8333-333333333333'; visitor='22222222-2222-4222-8222-222222222222'
site='11111111-1111-4111-8111-111111111111'; email='searchvisitor@p0.home.arpa'
ca=b'-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n'

def trust(*_args,**_kw):
    return NS(load_verify_locations=lambda **kw:None,cert_store_stats=lambda:dict(x509=1,crl=0,x509_ca=1))

class Entry(unittest.TestCase):
    def test_v2_gate_resolves_combined_closure_and_stops_before_any_launch(self):
        self.assertIsNone(case.SEARCH_ROSTER_IMAGE)
        for svc in ('keycloak','wikijs','searxng'):
            r=next(r for r in rows if (r['serviceId'],r['variant'])==(svc,'BROWSER'))
            print(svc+' sourceClosureSha256 '+closure(r))
        argv=['--check-appliance-browser',case.SEARXNG,sha(manifest.read_bytes()),closure(row),'/nonexistent/image','a'*64,
              '/nonexistent/site','/nonexistent/browser','b'*64,'/nonexistent/pw','/nonexistent/notice','--no-effects','--search-nonmember']
        err=io.StringIO()
        with redirect_stderr(err), self.assertRaises(ValueError): gate.appliance_browser(argv)
        self.assertEqual(err.getvalue(),'Appliance browser admission refused: read-only disposable search roster image.\n')

    def test_source_routes_distinguish_the_two_denials(self):
        base=ROOT/'graph/resources/fragments/v3/canonical/r10'
        server=json.loads((base/'generated-caddy.json').read_text())['apps']['http']['servers']['srv0']
        self.assertNotIn('errors',server)
        def routes(host):
            r,=[r for r in server['routes'] if r.get('match')==[{'host':[host+'.datamancy.net']}]]
            return r['handle'][0]['routes'][0]['handle'][0]['routes']
        auth,permit,deny=routes('websearch')
        self.assertEqual(deny,{'handle':[{'handler':'static_response','status_code':403}]})
        self.assertEqual(auth['handle'][-1]['rewrite'],dict(method='GET',uri='/oauth2/auth'))
        self.assertIn('admins|operators|agents',str(permit['match']))
        proxy=routes('keycloak-auth')[0]['handle'][-1]; self.assertEqual(proxy['upstreams'],[{'dial':'auth-gateway:4180'}])
        # Owner's allowed search is proxied, not Caddy's GROUP fallback. Neither
        # this route nor the selected native TLS wrapper defines an export error page.
        self.assertNotIn('static_response',str(permit)); self.assertNotIn('format',str(permit))
        kt=(ROOT/'src/main/kotlin/net/datamancy/platform/SearxngRuntime.kt').read_text()
        self.assertIn('formats: [html, json]',kt); self.assertIn('proxy_pass http://searxng:8080;',kt)
        self.assertNotIn('error_page',kt)

    def exercise(self,root,fault=None):
        work=root/'vm'; work.mkdir(); records=work/'searxng'; fixture=work/'keycloak'; image=root/'no-image'; disk=work/'site.raw'
        pw=root/'mock-playwright'; pw.mkdir(); shutil.copyfile(Path(__file__).with_name('offline-playwright.cjs'),pw/'index.js')
        args=NS(chromium_sha256='a'*64,playwright_module=pw,searxng=True,private_owner_mail=True,account_ui_readback=True,
                search_nonmember=True,cold_seconds=1,memory_mib=512,cpus=1,boot_seconds=5,
                runner_seconds=10,init_grace_seconds=2,shutdown_seconds=2); browser=root/'no-browser'; image_pin=sha(b'virtual image')
        policy=b'P0-COMMISSION-SEARXNG-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nsearxng-nonmember=searchvisitor\nOffline control only\n'
        data={}; outputs={}; opens=[]; path_fd={}; active=[]; original={}
        def put(p,b):
            self.assertNotIn(p,data);data[p]=b
            # The two unlink operations and dir_fd API need names but never bytes.
            if p.name in ('owner-mail.handoff','initial.txt','search-nonmember.initial.json'):p.touch(mode=0o600)
        def absent(p):
            return p not in data or (p.name in ('owner-mail.handoff','initial.txt','search-nonmember.initial.json') and not p.exists())
        def read(p):
            if absent(p): raise FileNotFoundError
            return data[p]
        ident=app.relay.load_identity(tr.RUNNER,tr.RUNNER_SHA256)
        def owner_predecessor(ph):  # external Keycloak runner's input contract, not evidence of first use
            s=json.loads(read(fixture/'site.json')); i=ident.intent_for(s,ph,True); h=sha(raw(i))
            put(fixture/(ph+'.intent.json'),raw(i));put(fixture/(ph+'.result.json'),raw(ident.result_for(i,h)))
            if ph=='first-use':
                put(fixture/'enrolled-totp.json',raw(dict(seed='P'*32,firstUseIntentSha256=h)))
                mi=dict(action='receive-and-redeem-once',ownerSubject=owner,firstUseIntentSha256=h,leafSha256=sha(b'leaf'),caSha256=sha(ca))
                put(fixture/'owner-mail.intent.json',raw(mi));put(fixture/'owner-mail.result.json',raw(dict(intentSha256=sha(raw(mi)),sameSubjectNativeAccountReturn=True,ownerInboxVerificationRedeemed=True)))
        def native_get(trust,url,bearer=None):
            if url==ident.DISCOVERY:return 200,raw(dict(issuer=ident.ISSUER,authorization_endpoint=ident.OIDC+'auth',token_endpoint=ident.OIDC+'token',userinfo_endpoint=ident.USERINFO))
            self.assertEqual(url,ident.USERINFO)
            return (200,raw(dict(sub=owner,preferred_username='labowner',email=ident.EMAIL))) if bearer=='offline-owner-token' else (401,b'')
        def imap(host,port,**kwargs):
            self.assertEqual((host,port),('mail',2993));self.assertEqual(active,['install']);opens.append('install')
            key=base64.urlsafe_b64encode(raw(dict(iss=ident.ISSUER,typ='verify-email',sub=visitor,eml=email))).decode().rstrip('=')
            msg=('From: p0verify@p0.home.arpa\r\nTo: '+email+'\r\n\r\n'+ident.ISSUER+'/login-actions/action-token?client_id=p0v3-edge&tab_id=t&key=a.'+key+'.c\r\n').encode()
            searches=iter([b'',b'1']);sock=NS(getpeercert=lambda binary_form=False:b'leaf' if binary_form else {'subjectAltName':[('DNS','mail')]})
            def uid(op,*argv):
                if op=='search':return 'OK',[next(searches)]
                self.assertEqual(argv[0],b'1');return ('OK',[b'1 (RFC822.SIZE %d)'%len(msg)]) if argv[1]=='(RFC822.SIZE)' else ('OK',[(b'1',msg)])
            return NS(sock=sock,uid=uid,login=lambda user,pw:('OK' if (user,pw)==(email,'4'*64) else 'NO',[]),
                      select=lambda name,readonly:('OK' if name=='INBOX' and readonly else 'NO',[]),logout=lambda:None)
        @contextmanager
        def directory(p):
            path=fixture if p==tr.FIXTURE_ALIAS else p; fd=os.open(path,os.O_DIRECTORY); path_fd[fd]=path
            try:yield fd
            finally:del path_fd[fd];os.close(fd)
        def absent_at(fd,*names):
            if not all(absent(path_fd[fd]/n) for n in names): raise RuntimeError('occupied')
        def save(_helper,path,fd,n,obj):
            self.assertEqual(path,path_fd[fd]); put(path/n,raw(obj));return sha(raw(obj))
        def call_worker(cmd):
            self.assertEqual(cmd[:3],['/usr/bin/python3','-IB',str(tr.SEARCH_RUNNER)])
            # main() keeps stderr private; retain only the fixed exit status. The
            # pinned identity loader is real; replace only the host I/O bindings.
            def load_selected(path,pin):
                self.assertEqual((path,pin),(tr.RUNNER,tr.RUNNER_SHA256)); return ident
            with patch.object(app.relay,'load_identity',load_selected),patch.object(sys,'argv',cmd[2:]),patch.object(os,'dup2'):
                return app.main()
        def check_command(cmd,label,**kw):
            if cmd[0]=='mount':return # no bind mount, directory() maps the alias
            self.assertEqual(cmd[3],'check');self.assertEqual(call_worker(cmd),0)
        actual_isolated=tr.isolated
        async def isolated(where,net,binary,boot,budget,command,*,custody_root,phase,policy_sha,searxng,actor_pins,owner_delivery=False):
            ph=phase; self.assertEqual((where,custody_root,binary,searxng,owner_delivery),(work/ph,work,browser,True,ph=='first-use'))
            self.assertEqual(policy_sha,sha(policy));self.assertEqual(actor_pins[0],image_pin)
            first=ph=='first-use'; sub=visitor if fault!='source' or first else owner
            public=(site+'\n'+sha(policy)+'\n'+'1'*64+'\n'+owner+'\n').encode()+ca
            frames=[(tr.HANDOFF[ph],0,(b'0'*64+b'\n' if first else b'')+public),(b'P',0,((b'1'*64+b'\n')*3)+ca)]
            if first:frames.append((b'A',0,b'2'*64+b'\n'+sha(b'leaf').encode()+b'\n'+ca))
            frames.append((b'N',0,(sub+'\n'+('3'*64+'\n'+'4'*64+'\n' if first else '')).encode()))
            async def receive():await asyncio.Future()
            bridge=NS(failure=asyncio.get_running_loop().create_future(),close=AsyncMock(),accept=Mock(),receive=receive)
            class Listener:
                async def __aenter__(self):return self
                async def __aexit__(self,*_):pass
            async def listen(fn,host,port,**kw):
                s=Listener();s.sockets=[NS(getsockname=lambda:(host,port))];return s
            calls=[]
            async def spawn(*argv,**kw):
                cmd=list(argv[argv.index('--')+1:]);calls.append(cmd[2]);ret=0
                if cmd[2]==str(tr.RUNNER):
                    self.assertEqual(cmd,command+(['--verify-owner-delivery'] if first else []));owner_predecessor(ph)
                else:ret=call_worker(cmd)
                return NS(wait=AsyncMock(return_value=ret))
            with patch.multiple(tr,namespace_setup=Mock(),connect=AsyncMock(return_value=(None,None)),Bridge=Mock(return_value=bridge),frame=AsyncMock(side_effect=frames)),patch.object(asyncio,'start_server',listen),patch.object(asyncio,'create_subprocess_exec',spawn):
                await actual_isolated(where,net,binary,boot,budget,command,custody_root=custody_root,phase=phase,policy_sha=policy_sha,
                                      searxng=searxng,owner_delivery=owner_delivery,actor_pins=actor_pins)
            self.assertEqual(calls,[str(tr.RUNNER),str(tr.SEARCH_RUNNER)])
        def popen(argv,**kw):
            # No command in either branch is launched. Run the *actual* namespace
            # argv parser in-process, with the virtio and kernel boundary doubled.
            if argv[0]=='qemu-system-x86_64':
                ph=kw['cwd'].name; active[:]=[tr.SEARCH_PHASE[ph]]
                vol=disk if ph!='restore' else work/'independent-copy'
                self.assertIn('if=virtio,format=raw,file='+str(vol),argv)
                self.assertIn('if=virtio,format=qcow2,readonly=on,file='+str(image),argv)
                self.assertEqual(argv[argv.index('-nic')+1],'none')
                inject=any('binary:p0-commission-v1=' in word for word in argv);self.assertEqual(inject,ph=='first-use')
                uart=io.BytesIO(tr.INIT_READY+b'\nUnmounted unit var-lib-p0.mount at /var/lib/p0.\nSystem Power Off\n')
                return nullcontext(NS(stdout=uart,poll=lambda:None))
            self.assertEqual(argv[0],'unshare'); cut=argv.index('--isolated'); phase=argv[argv.index('--cycle-phase')+2]
            self.assertEqual(active,[tr.SEARCH_PHASE[phase]])
            with patch.object(sys,'argv',argv[cut-1:]),patch.dict(os.environ,SEARXNG_CONTROL_PHASE=active[0],SEARXNG_CONTROL_FAULT=fault or ''):
                rc=tr.main()
            # End of simulated mount namespace; only its empty alias existed on disk.
            tr.FIXTURE_ALIAS.rmdir()
            if rc:return nullcontext(NS(returncode=rc,poll=lambda:rc))
            if phase=='first-use':
                original.update({p:b for p,b in data.items() if p.parent==records and not absent(p)})
            else:
                # Recovery can append host-side witnesses. It must not replace
                # the INSTALL oracle, projection, enrolled slots or action intents.
                self.assertTrue(original and all(read(p)==b for p,b in original.items()))
                self.assertTrue(absent(records/'search-nonmember.initial.json'))
            return nullcontext(NS(returncode=0,poll=lambda:0))
        class MemoryCase(case.Case):
            def unchanged(inner):
                for n,h in inner.records.items():self.assertEqual(h,sha(raw(outputs[n])))
            @contextmanager
            def source_fence(inner,src):self.assertEqual(src,disk);yield;inner.fenced=True
        c=MemoryCase(root,dict(case=case.SEARXNG,imageSha256=image_pin,policySha256=sha(policy),privateOwnerDelivery=True,searchActorMode='searxng-nonmember-v1'),row,None,
                     lambda p,o:outputs.setdefault(p.name,o) is o and sha(raw(o)),None)
        c.publish('case-intent.json',{'control':'memory only'})
        # Actual digest for all source files; disk and crypto endpoints here exist ONLY in memory.
        real_digest=tr.digest
        processes=NS(Popen=popen,DEVNULL=tr.subprocess.DEVNULL,PIPE=tr.subprocess.PIPE,SubprocessError=tr.subprocess.SubprocessError)
        with patch.multiple(ident,fixture=directory,private=lambda fd,n:read(path_fd[fd]/n),absent=absent_at,save=save,bind_namespace=Mock(),
                            isolated_environment=lambda _:nullcontext([]),native_get=native_get,empty_nss=Mock()), \
             patch.multiple(app.relay,admit_browser=Mock(),relay_trust=lambda _i,p,_e,roots:{k:(p/k,None) for k in roots}), \
             patch.object(time,'sleep'),patch.object(ssl,'SSLContext',trust),patch.object(imaplib,'IMAP4_SSL',imap), \
             patch.object(case,'file_sha',lambda p:sha(read(p))),patch.multiple(tr,private_file=put,private_read=read,absent=absent,quiet=check_command,
                 digest=lambda p:image_pin if p==image else sha(b'virtual source') if p==disk else real_digest(p),file_identity=lambda p:('virtual',str(p)),
                 cold_copy=lambda r,s,b:(r/'independent-copy',('virtual',str(s)),sha(b'virtual source')),
                 subprocess=processes,isolated=isolated,FIXTURE_ALIAS=work/'alias',stop=Mock(),fsck=Mock()), \
             patch.object(tr.shutil,'copyfile',Mock()),redirect_stdout(io.StringIO()):
            if fault:
                with self.assertRaises(tr.TransportError):tr.cycle(args,image,browser,work,disk,site,policy,case=c)
                self.assertNotIn('restore-result.json',outputs)
                self.assertEqual(c.index,1 if fault=='source' else 0)
                if fault=='subject':
                    self.assertIn(records/'search-nonmember.redeem-mail.intent.json',data)
                    self.assertNotIn(records/'search-nonmember.install.result.json',data)
                if fault=='source': self.assertNotIn(records/'reboot.intent.json',data)
                if fault=='pair': self.assertNotIn(records/'source-oracle.json',data)
            else:
                tr.cycle(args,image,browser,work,disk,site,policy,case=c); self.assertEqual(c.index,3)
                for phase,n in zip(('install','reboot','restore'),('install-result.json','reboot-check.json','restore-result.json')):
                    out=outputs[n];self.assertEqual(out['deniedSearchUiSha256'],sha(read(records/f'search-nonmember.{phase}.result.json')))
                    self.assertEqual(out['nonmemberProjectionSha256'],sha(read(records/'search-nonmember.projection.json')))
                    self.assertEqual(out['originalSearchOracleSha256'],sha(read(records/'source-oracle.json')))
                self.assertEqual(outputs['restore-result.json']['sourceInstallSha256'],c.records['install-result.json'])
            self.assertEqual(opens,[] if fault=='pair' else ['install'])

    def test_host_cycle(self):
        for fault in (None,'subject','source','pair'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as d:self.exercise(Path(d),fault)

if __name__=='__main__':
    if sys.argv[1:]==['--closures']:
        # Review output, not an authority file. Recompute for every consumer of
        # the changed entry, not just the three scoped appliance browser cases.
        print('manifestSha256',sha(manifest.read_bytes()))
        for r in rows:
            if r['runner']=='scripts/qualified-runner.py':
                print('/'.join(r[k] for k in ('serviceId','journey','surface','variant')),closure(r))
    else: unittest.main()

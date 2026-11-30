"""Offline I/O boundary for the proposed host entry. Imported only by check_mas_proposals.
All images, files and rows below are synthetic. The launcher registry is doubled
ONLY in this interpreter, after testing its real refusal. Nothing boots or connects.
"""
from mas_pty_boundary import exercise
from mas_db_boundary import projection
import base64
from contextlib import nullcontext, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

KEY='matrix-authentication-service--workflow--web--browser'
ROLES=('member-a','member-b','nonmember'); NAMES=('chatfirst','chatsecond','chatoutside')
SUBS=['00000000-0000-4000-8000-'+str(i)*12 for i in (1,2,3)]
SITE='00000000-0000-4000-8000-'+'0'*12
CERT=b'-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n'
sha=lambda b:hashlib.sha256(b).hexdigest()

def test(d,checkout,classpath):
    suite=d/'qualification'; runners=suite/'runners'; manifest=suite/'cases/manifest.json'
    row,=(r for r in json.loads(manifest.read_bytes())['cases'] if r['adapter']=='runners/matrix-authentication-service-browser.py')
    files=sorted({row['runner'],row['adapter'],*row['runnerFiles']})
    for rel in files:
        dst=suite/rel
        if not dst.exists():dst.parent.mkdir(exist_ok=True,parents=True);shutil.copy2(checkout/'qualification'/rel,dst)
    for rel in ('image/ovmf_test.py','image/cold-site.py'):
        shutil.copy2(checkout/rel,d/rel)
    closure=sha(''.join(f'{f}\t{sha((suite/f).read_bytes())}\n' for f in files).encode())
    src=runpy.run_path; main=src(str(suite/row['runner'])); host=src(str(runners/'guest_mas_host.py'))
    sandbox=d/'m';sandbox.mkdir(mode=0o700);image=sandbox/'image';image.write_bytes(b'OFFLINE MODEL ONLY');image.chmod(0o400)
    browser=sandbox/'elf';browser.write_bytes(b'\x7fELFOFFLINE');browser.chmod(0o500)
    pw=sandbox/'node_modules/playwright';pw.mkdir(parents=True);core=pw.with_name('playwright-core');core.mkdir()
    for path in (pw,core):(path/'package.json').write_text('{}')
    shutil.copy2(checkout/'qualification/tests/mas_playwright_boundary.cjs',pw/'index.js')
    notice=sandbox/'notice';notice.write_text('Synthetic offline notice only.');root=sandbox/'r'
    args=['--execute-appliance-browser',KEY,sha(manifest.read_bytes()),closure,str(image),sha(image.read_bytes()),str(root),str(browser),sha(browser.read_bytes()),str(pw),str(notice),'--accept-disposable-qbt-notice']
    # The actual v2 Kotlin command/closure, not hand-built input to the Python runner.
    built=json.loads(subprocess.check_output(['java','-Xmx128m','-cp',classpath,'net.datamancy.acceptance.EntryKt',manifest,*args[4:]],timeout=20))
    assert built==['/usr/bin/python3','-IB',str(suite/row['runner']),*args];args=built[3:]
    phases=[]; reviewed=False; original_key=None; tr=None
    def frame(phase,pin):
        return '\n'.join([SITE,pin,*[str(i)*64 for i in range(4)],*SUBS,'']).encode()+CERT*2+(b''.join((str(i)*64+'\n').encode() for i in range(1,8))+CERT if phase=='install' else b'')
    def snapshot(extra=False):return projection(runners/'guest_mas_links.sh',SUBS,NAMES,host['PROVIDER'],extra)
    def pid_disk(work,*_): # external site/backup boundary, no VM/disk format
        p=work/'site.raw';p.write_bytes(b'offline bytes');return p,SITE
    def cold_copy(work,source,_):
        p=work/'restore.model';shutil.copyfile(source,p);assert not p.samefile(source);return p,tr['file_identity'](source),sha(source.read_bytes())
    def phase_io(args,image,browser,work,disk,uuid,commission,cmd,*,phase,custody_root,policy_sha):
        nonlocal original_key
        p={'first-use':'install'}.get(phase,phase);assert p==host['PHASES'][len(phases)] and (commission is not None)==(p=='install')
        assert uuid==SITE and disk.name==('restore.model' if p=='restore' else 'site.raw') and cmd[:4]==['/usr/bin/python3','-IB',str(runners/'guest_mas_host.py'),p]
        path=Path(cmd[4]); assert Path(cmd[6])==pw and Path(cmd[7])==browser and cmd[5]==policy_sha
        snap=snapshot()
        def worker(payload):
            host['worker'](p,path,payload,browser,pw,cmd[8]); before=host['fingerprints'](path)
            for foreign in (snap.replace(SUBS[0].encode(),SUBS[2].encode()),snapshot(extra=True)):
                try:host['settle'](path,p,foreign)
                except (KeyError,ValueError): pass
                else:raise AssertionError('accepted foreign native account')
            if p!='install':
                refused=False
                try:host['worker'](p,path,payload+CERT,browser,pw,cmd[8])
                except ValueError:refused=True
                assert refused, 'accepted extra recovery commissioning material'
            assert before==host['fingerprints'](path)
        exercise(tr,cmd,work,browser,phase,path.parent,policy_sha,frame(p,policy_sha),snap,worker)
        contract=host['private'](path/'mas-chat-v1.json');digest=sha(contract)
        if not phases:original_key=digest
        assert original_key==digest
        readers=host['chat_principals'](contract,original_key,site_id=SITE,policy_pin=policy_sha,image_pin=sha(image.read_bytes()),subjects=dict(zip(ROLES,SUBS)));assert 'session' not in readers['nonmember']
        if p=='restore':
            try:host['chat_principals'](contract,'0'*64,site_id=SITE,policy_pin=policy_sha,image_pin=sha(image.read_bytes()),subjects=dict(zip(ROLES,SUBS)))
            except ValueError:pass
            else:raise AssertionError('accepted wrong install anchor')
        phases.append(p)
    # Disk isolation/source freeze, TLS/NSS, IMAPS and the browser are external
    # boundaries. Keep real pipe, driver, form/redirect policy, journal and comparisons.
    def module(name):
        ns=SimpleNamespace(**src(str(runners/name)))
        if name=='guest_keycloak_browser.py':
            ns.bind_namespace=lambda:None;ns.isolated_environment=lambda scratch:nullcontext([]);ns.empty_nss=lambda dbs:None;ns.issuer_discovery=lambda t:None
        elif name=='guest_https_relay.py':ns.relay_trust=lambda *a:{'identity':(Path('model'),None)}
        elif name=='guest_owner_mail.py':
            class Mailbox:
                def __init__(self,n):
                    i=NAMES.index(n.split('@')[0]);claim=dict(iss=ns.ISSUER,sub=SUBS[i],typ='verify-email',eml=n)
                    token=base64.urlsafe_b64encode(json.dumps(claim).encode()).rstrip(b'=').decode()
                    self.msg=(f'From: {ns.SENDER}\r\nTo: {n}\r\n\r\n{ns.ISSUER}/login-actions/action-token?client_id=matrix-mas&key=test.{token}.model\r\n').encode()
                def uid(self,op,_,q):
                    if op=='search':return 'OK',[b'1']
                    if q=='(RFC822.SIZE)':return 'OK',[f'RFC822.SIZE {len(self.msg)}'.encode()]
                    assert op=='fetch' and q=='(BODY.PEEK[]<0.65536>)';return 'OK',[(None,self.msg)]
            ns._inbox=lambda c,p,s,n:nullcontext(Mailbox(n))
        return ns
    def source(path,*a,**k):
        nonlocal tr
        ns=src(path,*a,**k);name=Path(path).name
        if name=='appliance_keycloak_case.py':
            gl=ns['execute'].__globals__;assert gl['MAS_REVIEWED_IMAGES']==frozenset()
            if reviewed:gl['MAS_REVIEWED_IMAGES']={sha(image.read_bytes())} # synthetic release/physical admission only
            gl['PW_TREE']=gl['playwright_tree'](pw)
        elif name=='cold-site.py':
            ns['check_site']=lambda fd:os.pread(fd,13,0)==b'offline bytes' or (_ for _ in ()).throw(AssertionError('wrong disk'))
        elif name=='test-private-browser-transport.py':
            tr=ns;ns['standalone_image']=lambda image:None
            # External publication boundary: no synthetic VM verification record, even temporarily.
            def store(path,data):
                if path.name!='verified.json':ns['private_file'](path,data)
            ns['launch'].__globals__.update(standalone_image=lambda image:None,new_site=pid_disk,cold_copy=cold_copy,run_phase=phase_io,private_file=store)
        return ns
    def discard_receipt(path,value):
        # Preserve gate inputs, but never publish a stand-in appliance result/receipt.
        if path.name!='mas-gate.json':value={'offline-boundary-only':path.name}
        return main['save'](path,value)
    # Allow only a node process running this exact service driver with the local
    # browser boundary; fail immediately rather than fall through to external I/O.
    def audit(event,params):
        if event in ('socket.connect','os.system','os.posix_spawn'):raise AssertionError('external I/O in MAS control')
        if event=='subprocess.Popen':
            exe,argv,*_=params
            if str(exe)=='/usr/bin/perl' and Path(argv[1]).parent.parent==root/'vm' and Path(argv[1]).name=='bridge.pl':return
            assert str(exe)=='/usr/bin/node' and Path(argv[1])==runners/'guest_mas_driver.cjs' and Path(argv[2])==pw
    sys.addaudithook(audit)
    with patch.object(runpy,'run_path',source),patch.dict(main['appliance_browser'].__globals__,save=discard_receipt),patch.dict(host['worker'].__globals__,module=module),patch('shutil.disk_usage',return_value=SimpleNamespace(free=2**50)):
        try:main['appliance_browser'](args)
        except ValueError:assert not root.exists()
        else:raise AssertionError('live image gate was open')
        with redirect_stdout(io.StringIO()):main['appliance_browser'](['--check-appliance-browser',*args[1:-1],'--no-effects'])
        assert not root.exists() and not phases
        reviewed=True
        try:
            with redirect_stdout(io.StringIO()):main['appliance_browser'](args)
        except Exception as error:
            import traceback
            cause=error.__context__ or error
            stage=pw.parent/'last-model-stage'; print('model:',stage.read_text() if stage.exists() else 'before first request',file=sys.stderr)
            print('offline stop:',type(cause).__name__,[(Path(f.filename).name,f.name,f.lineno) for f in traceback.extract_tb(cause.__traceback__)],file=sys.stderr)
            raise
    assert phases==list(host['PHASES']);print('OK: held v2 entry; offline INSTALL / no-policy reboot / fenced restore; wrong subjects, outsider row and wrong source refused')

if __name__=='__main__':test(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3])

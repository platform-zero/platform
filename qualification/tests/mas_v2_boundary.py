"""Offline I/O boundary for the proposed host entry. Imported only by check_mas_proposals.
All images, files and rows below are synthetic. The launcher registry is doubled
ONLY in this interpreter, after testing its real refusal. Nothing boots or connects.
"""
import base64
from contextlib import contextmanager, nullcontext, redirect_stdout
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

def test(d,checkout):
    suite=d/'qualification'; runners=suite/'runners'; manifest=suite/'cases/manifest.json'
    row,=(r for r in json.loads(manifest.read_bytes())['cases'] if r['adapter']=='runners/matrix-authentication-service-browser.py')
    files=sorted({row['runner'],row['adapter'],*row['runnerFiles']})
    for rel in files:
        dst=suite/rel
        if not dst.exists():dst.parent.mkdir(exist_ok=True,parents=True);shutil.copy2(checkout/'qualification'/rel,dst)
    for rel in ('image/ovmf_test.py','image/cold-site.py'):
        shutil.copy2(checkout/rel,d/rel)
    closure=sha(''.join(f'{f}\t{sha((suite/f).read_bytes())}\n' for f in files).encode())
    src=runpy.run_path; main=src(str(suite/row['runner'])); host=src(str(runners/'guest_mas_host.py')); fixture=src(str(runners/'guest_mas_fixture.py'))
    sandbox=d/'m';sandbox.mkdir(mode=0o700);image=sandbox/'image';image.write_bytes(b'OFFLINE MODEL ONLY');image.chmod(0o400)
    browser=sandbox/'elf';browser.write_bytes(b'\x7fELFOFFLINE');browser.chmod(0o500)
    pw=sandbox/'node_modules/playwright';pw.mkdir(parents=True);core=pw.with_name('playwright-core');core.mkdir()
    for path in (pw,core):(path/'package.json').write_text('{}')
    shutil.copy2(checkout/'qualification/tests/mas_playwright_boundary.cjs',pw/'index.js')
    notice=sandbox/'notice';notice.write_text('Synthetic offline notice only.');root=sandbox/'r'
    args=['--execute-appliance-browser',KEY,sha(manifest.read_bytes()),closure,str(image),sha(image.read_bytes()),str(root),str(browser),sha(browser.read_bytes()),str(pw),str(notice),'--accept-disposable-qbt-notice']
    phases=[]; reviewed=False; original_key=None
    def frame(phase,pin):
        return '\n'.join([SITE,pin,*[str(i)*64 for i in range(4)],*SUBS,'']).encode()+CERT*2+(b''.join((str(i)*64+'\n').encode() for i in range(1,8))+CERT if phase=='install' else b'')
    def snapshot():
        return ('\n'.join([f'I\t{s}\t{n}\t{n}@p0.home.arpa\tt\tt\t0\t1\t1' for n,s in zip(NAMES,SUBS)]+[f'M\t{n}\t{s}\t{host["PROVIDER"]}\t00000000-0000-4000-8000-{str(i+4)*12}\tf' for i,(n,s) in enumerate(zip(NAMES[:2],SUBS[:2]))])+'\n').encode()
    def pid_disk(work,*_): # external site/backup boundary, no VM/disk format
        p=work/'source.model';p.write_bytes(b'offline bytes');return p,SITE
    def cold_copy(work,source,_):
        p=work/'restore.model';shutil.copyfile(source,p);return p,source.stat().st_ino,sha(source.read_bytes())
    def phase_io(args,image,browser,work,disk,uuid,commission,cmd,*,phase,custody_root,policy_sha):
        nonlocal original_key
        p={'first-use':'install'}.get(phase,phase);assert p==host['PHASES'][len(phases)] and (commission is not None)==(p=='install')
        assert uuid==SITE and disk.name==('restore.model' if p=='restore' else 'source.model') and cmd[:4]==['/usr/bin/python3','-IB',str(runners/'guest_mas_host.py'),p]
        path=Path(cmd[4]); assert Path(cmd[6])==pw and Path(cmd[7])==browser and cmd[5]==policy_sha
        payload=frame(p,policy_sha);host['worker'](p,path,payload,browser,pw,cmd[8]); snap=snapshot()
        for foreign in (snap.replace(SUBS[0].encode(),SUBS[2].encode()),snap+b'M\tchatoutside\tbad\tbad\tbad\tf\n'):
            try:host['settle'](path,p,foreign)
            except (KeyError,ValueError): pass
            else:raise AssertionError('accepted foreign native account')
        digest=host['settle'](path,p,snap); contract=host['private'](path/'mas-chat-v1.json')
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
            ns._inbox=lambda c,p,s,n:nullcontext(n);ns._await_link=lambda box,seconds,parse:parse(box)
            def link(box,sub,mail,client):
                assert client=='matrix-mas' and box==mail==NAMES[SUBS.index(sub)]+'@p0.home.arpa';return 'https://auth.p0.home.arpa/realms/p0v3/login-actions/action-token?client_id=matrix-mas&key=offline'
            ns._verification_link=link
        return ns
    def source(path,*a,**k):
        ns=src(path,*a,**k);name=Path(path).name
        if name=='appliance_keycloak_case.py':
            gl=ns['execute'].__globals__;assert gl['MAS_REVIEWED_IMAGES']==frozenset()
            if reviewed:gl['MAS_REVIEWED_IMAGES']={sha(image.read_bytes())} # synthetic release/physical admission only
            gl['PW_TREE']=gl['playwright_tree'](pw)
            # Test disk boundary: source is a tiny inert file; ensure restore uses independent inode.
            ns['Case'].source_fence=fence
        elif name=='test-private-browser-transport.py':
            ns['launch'].__globals__.update(standalone_image=lambda image:None,new_site=pid_disk,cold_copy=cold_copy,run_phase=phase_io,file_identity=lambda p:p.stat().st_ino)
        return ns
    @contextmanager
    def fence(case,source):
        assert case.index==2 and not case.fenced and not source.samefile(source.with_name('restore.model'));yield;case.fenced=True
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
            assert str(exe)=='/usr/bin/node' and Path(argv[1])==runners/'guest_mas_driver.cjs' and Path(argv[2])==pw
    sys.addaudithook(audit)
    with patch.object(runpy,'run_path',source),patch.dict(main['appliance_browser'].__globals__,save=discard_receipt),patch.dict(host['worker'].__globals__,module=module),patch('shutil.disk_usage',return_value=SimpleNamespace(free=2**50)):
        try:main['appliance_browser'](args)
        except ValueError:assert not root.exists()
        else:raise AssertionError('live image gate was open')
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

if __name__=='__main__':test(Path(sys.argv[1]),Path(sys.argv[2]))

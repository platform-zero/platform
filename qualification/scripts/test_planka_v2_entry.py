#!/usr/bin/python3
"""Offline only. Apply the coordinator diffs in an owned disposable SOURCE copy.
Run the real Python v2 entry, Case, cycle, worker and Node phase. Double media,
boot/disk/TLS and browser/human I/O, never the phase predicate or its result.
"""
import asyncio
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[2]
PROPOSALS=BASE/'qualification/coordination/browser-audit/planka-proposals'
KEY='planka--workflow--web--browser'
PINS=('test-private-browser-transport.py','tests/private-browser-transport.sh','cold-site.py','ovmf_test.py')
sha=lambda b: hashlib.sha256(b).hexdigest()


def stage(dst):
    files={'qualification/cases/manifest.json','qualification/src/main/kotlin/net/datamancy/acceptance/Coverage.kt',
           'image/commission-policy.py','image/guest/site-commission.sh',*('image/'+n for n in PINS)}
    # Include transitive helpers as declared by the PROPOSED row, not untracked working directories.
    for p in sorted(PROPOSALS.glob('*.patch')):
        files.update(line[6:] for line in p.read_text().splitlines() if line.startswith('--- a/'))
    def copy(f):
        t=dst/f;t.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(BASE/f,t)
    for f in files:copy(f)
    for p in sorted(PROPOSALS.glob('*.patch')):
        subprocess.run(['patch','--batch','--fuzz=0','-p1','-i',str(p)],cwd=dst,stdout=subprocess.DEVNULL,check=True)
    manifest=dst/'qualification/cases/manifest.json'; row=next(r for r in json.loads(manifest.read_bytes())['cases'] if r['serviceId']=='planka' and r['surface']=='WEB')
    for n in [row['runner'],row['adapter'],*row['runnerFiles']]:
        f='qualification/'+n
        if f not in files:copy(f)
    return row


def control(tmp,mode):
    src=tmp/'src';row=stage(src);suite=src/'qualification';runners=suite/'runners';model_module=tmp/'node_modules/playwright';model_module.mkdir(parents=True)
    modules=[model_module,model_module.parent/'playwright-core'];fixture=BASE/'qualification/scripts/planka_offline_boundary.cjs'
    for m in modules:m.mkdir(exist_ok=True);(m/'package.json').write_text('{}')
    shutil.copyfile(fixture,model_module/'index.js');case_dir=tmp/'case';vm=case_dir/'vm'
    # Keep model state OUT of the pinned Playwright module tree.
    model_config=tmp/'unit.json';(model_module/'index.js').write_text((model_module/'index.js').read_text().replace("path.join(__dirname,'unit.json')",repr(str(model_config))))
    policy=tmp/'policy';keys=subprocess.check_output(['/usr/bin/node',str(fixture)],text=True).split();assert len(keys)==3
    note=tmp/'notice';note.write_text('Offline vectors only. No site agreement.\n')
    subprocess.run([sys.executable,'-B',src/'image/commission-policy.py','--owner-login','labowner','--owner-email','labowner@p0.invalid',
       '--planka-notice',note,'--accept-qbittorrent-notice','--planka-manual-roster','speceditor','specvisitor',*keys,policy],check=True)
    image=tmp/'unit.qcow2';image.write_bytes(b'offline test vector; not a disk');image.chmod(0o400)
    elf=tmp/'unit.elf';elf.write_bytes(b'\x7fELFnot runnable');elf.chmod(0o500)
    h=lambda f: sha(f.read_bytes());tree=lambda: sha(''.join(sorted(f'{p.relative_to(m.parent)}\t{h(p)}\n' for m in modules for p in m.iterdir())).encode())
    files=sorted({row['runner'],row['adapter'],*row['runnerFiles']});closure=sha(''.join(f'{p}\t{h(suite/p)}\n' for p in files).encode());manifest=h(suite/'cases/manifest.json')
    args=['--execute-appliance-browser',KEY,manifest,closure,*map(str,[image,h(image),case_dir,elf,h(elf),model_module,policy]),'--accept-disposable-qbt-notice']
    native=runpy.run_path; seen=[];boundary=[]; initial_hash=None
    def loader(path,*a,**kw):
        nonlocal initial_hash
        out=native(path,*a,**kw);name=Path(path).name
        if name=='appliance_keycloak_case.py':
            g=out['execute'].__globals__;assert not g['PLANKA_MEDIA'];g.update(PLANKA_MEDIA={h(image)},PW_TREE=tree())
        if name=='guest_planka_host.py':
            g=out['worker'].__globals__
            @contextlib.contextmanager
            def tls(site,ca,module,binary,digest):
                assert site['host']=='planka.p0.home.arpa' and site['caSha256']==sha(ca) and digest==h(elf) and module==model_module and binary==elf
                # Only the TLS/NSS + process namespace boundary is a double.
                assert g['drive'](module,binary,'untrusted')=={'untrusted':True};yield
            g['trusted']=tls
        if name=='cold-site.py':
            out['check_site']=lambda fd: json.loads(os.pread(fd,8192,0)) # temp JSON model instead of ext4
        if name=='test-private-browser-transport.py':
            g=out['launch'].__globals__
            def new_site(work,_size):
                p=work/'site.raw';p.write_text(json.dumps(dict(users={},members=[],lists=[],comments=[],writes=0)));p.chmod(0o600);return p,'offline-uuid'
            def cold(work,p,_timeout):
                dst=work/'restored.raw';shutil.copyfile(p,dst);assert not dst.samefile(p) and h(dst)==h(p);return dst,g['file_identity'](p),h(p)
            def boot(_args,_image,browser,work,disk,_uuid,commission,command,*,phase,custody_root,policy_sha):
                nonlocal initial_hash
                stage_name=g['SEARCH_PHASE'][phase];assert commission==(policy.read_bytes() if phase=='first-use' else None)
                assert command[3]==stage_name and Path(command[4])==vm/'planka' and command[5]==h(policy) and browser==elf
                assert disk==(vm/('restored.raw' if phase=='restore' else 'site.raw'))
                before=h(disk);model_config.write_text(json.dumps(dict(runners=str(runners),root=str(vm/'planka'),model=str(disk),phase=stage_name,decline=mode=='declined')))
                if phase=='restore' and mode=='wrong-actor':
                    state=json.loads(disk.read_bytes());state['users']['editor']['role']='admin';disk.write_text(json.dumps(state))
                if phase=='restore' and mode=='changed-password':
                    (vm/'planka/attended/nonmember.native').write_bytes(b'0'*64)
                if phase=='restore' and mode=='changed-oracle':
                    (vm/'planka/planka-install-oracle.json').write_text('{}')
                ca=b'-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n'
                frame=f'{stage_name}\n00000000-0000-4000-8000-000000000001\n{policy_sha}\n'.encode()+b'a'*64+b'\n'+ca
                # Exercise real isolated() argument/opcode selection and worker readback;
                # substitute only virtio, loopback listener and unshare/worker process I/O.
                async def connect(path,timeout):
                    assert path==work/'browser.sock'; reader=asyncio.StreamReader();reader.feed_data(g['HEADER'].pack(b'B',0,len(frame))+frame)
                    class Writer:
                        def close(self): pass
                        async def wait_closed(self): pass
                    return reader,Writer()
                class Listener:
                    async def __aenter__(self):return self
                    async def __aexit__(self,*_):pass
                async def listen(_callback,ip,port,**_):assert (ip,port)==('127.0.0.1',443);return Listener()
                async def child(*cmd,**opts):
                    assert list(cmd)==['unshare','-U','--map-user=1000','--map-group=1000','setpriv','--no-new-privs','--',*command];assert opts['cwd']==work
                    class Process:
                        returncode=None
                        async def communicate(self,data):
                            boundary.append(phase); loader(command[2])['worker'](stage_name,Path(command[4]),policy_sha,Path(command[6]),Path(command[7]),command[8],data);self.returncode=0
                    return Process()
                def namespace(w,net,*,planka):assert w==work and net=='offline' and planka
                with patch.dict(g,{'connect':connect,'namespace_setup':namespace}),patch.object(asyncio,'start_server',listen),patch.object(asyncio,'create_subprocess_exec',child):
                    asyncio.run(g['isolated'](work,'offline',browser,2,15,command,custody_root=custody_root,phase=phase,policy_sha=policy_sha,planka=True))
                oracle=vm/'planka/planka-install-oracle.json'
                if phase=='first-use':assert json.loads(disk.read_bytes())['writes']==6;initial_hash=h(oracle)
                else:assert before==h(disk) and initial_hash==h(oracle)
                seen.append(phase)
            g.update(new_site=new_site,cold_copy=cold,run_phase=boot,standalone_image=lambda p: p==image)
        return out
    entry=native(suite/'scripts/qualified-runner.py')['appliance_browser']
    # Physical capacity and media/artifact inventories are synthetic; pin checks are not skipped.
    with patch.object(runpy,'run_path',loader),patch.object(shutil,'disk_usage',return_value=SimpleNamespace(free=200*1024**3)),contextlib.redirect_stdout(io.StringIO()):
        try:entry(args)
        except Exception:
            if mode=='ok':raise
            if mode=='declined':
                assert boundary==['first-use'] and not seen and not (case_dir/'install-result.json').exists()
                assert not (vm/'planka/planka-install-create-editor.intent').exists()
            else:assert boundary==['first-use','reboot','restore'] and seen==['first-use','reboot']
            assert not (case_dir/'restore-result.json').exists()
            assert (case_dir/'stopped.json').exists()
        else:
            assert mode=='ok' and boundary==seen==['first-use','reboot','restore']
            for n in ['install-result','reboot-check','restore-result']:
                result=json.loads((case_dir/(n+'.json')).read_bytes());assert result['originalPlankaOracleSha256']==initial_hash


if __name__=='__main__':
    if not __debug__ or os.getuid()==0:sys.exit('unprivileged offline Python required')
    os.umask(0o077)
    for mode in ('ok','declined','wrong-actor','changed-oracle','changed-password'):
        with tempfile.TemporaryDirectory(dir=BASE,prefix='.planka-unit-') as d:control(Path(d),mode)
        print('offline v2 source control:',mode,'OK')

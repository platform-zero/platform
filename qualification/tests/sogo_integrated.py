"""Run only in the jointly patched SOURCE copy. No launch(), VM, product, or operator acceptance.
The unreviewed v2 entry must refuse. Exercise the same post-admission host command/frame/worker path
with socket, namespace, certificate and Playwright I/O doubles. Never publish a Case result.
"""
import asyncio
from contextlib import nullcontext, redirect_stderr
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
import yaml
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT=Path(__file__).resolve().parents[2]
SUITE=ROOT/'qualification'
def sha(raw):return hashlib.sha256(raw).hexdigest()

def projection():
    fragments=ROOT/'graph/resources/fragments/v3'
    sogo,mail=(yaml.safe_load((fragments/p/'fragment.yaml').read_bytes()) for p in ('sogo/r2','mailserver/r1'))
    p={r['id']:r for r in sogo['processes']+mail['processes']}
    for name,uid,volume,target in [('sogod',994,'sogo-home','/home/sogo'),('mail',2000,'mail-store','/data')]:
        assert p[name]['userId']==uid and {'volume':volume,'target':target} in p[name]['volumes']
        assert {'id':volume,'userId':uid} in sogo['volumes']+mail['volumes']
    assert p['sogo-db-init']['userId']==999 and p['mail-init']['userId']==2000
    assert not {'mail-init','sogo-db-init'} & set(mail['restore']['processes']+sogo['restore']['processes'])
    def walk(obj):
        if isinstance(obj,dict):
            yield obj
            for v in obj.values():yield from walk(v)
        elif isinstance(obj,list):
            for v in obj:yield from walk(v)
    route,=[r for r in walk(json.loads((fragments/'canonical/r10/manifest.yaml').read_bytes())) if r.get('host')=='groupware.datamancy.net']
    assert (route['policy'],route['network'],route['process'],route['port'])==('APP','sogo-web','groupware',8443)


def check(root):
    projection()
    sys.path.insert(0,str(ROOT/'image'))
    tr=runpy.run_path(str(ROOT/'image/test-private-browser-transport.py'))
    notice=root/'notice'; notice.write_text('Offline scope only.\n')
    record=root/'record'
    subprocess.run([sys.executable,'-IB',ROOT/'image/commission-policy.py','--owner-login','labowner','--owner-email',
                    'labowner@p0.invalid','--planka-notice',notice,'--sogo-private-drafts',record],check=True)
    raw=tr['sogo_record'](record); assert b'qbittorrent=not-accepted\n' in raw
    # Run the guest's pure grammar, not enroll/value or a root/site simulation.
    text=(ROOT/'image/guest/site-commission.sh').read_text(); grammar=text[text.index('declare -A people'):text.index('has_site_history()')]
    grammar='set -euo pipefail; export LC_ALL=C; fail() { exit 1; };\n'+grammar+'\nvalidate "$1"; [[ $owner_mail:$wiki_roster:$seafile_roster:$sogo_roster == off:off:off:enrolled ]]'
    for n,data in enumerate((raw,raw.replace(b'SOGO1',b'SOGO2'),raw+b'\nowner-mail=private-delivery\n',raw.replace(b'sogo=private-drafts',b'sogo=unknown'))):
        record.write_bytes(data);status=subprocess.run(['bash','-c',grammar,'parse',record],capture_output=True).returncode
        assert (status==0)==(n==0)
        try:tr['sogo_record'](record)
        except tr['TransportError']:assert n!=0
        else:assert n==0
    record.write_bytes(raw)
    try: tr['policy'](record,sogo=True)
    except tr['TransportError']:pass
    else:raise AssertionError('missing decision accepted')
    # Exercise qualified-runner.py -> existing row -> sogo-browser.py -> actual closed admission.
    manifest=(SUITE/'cases/manifest.json').read_bytes(); row=next(r for r in json.loads(manifest)['cases'] if
        (r['serviceId'],r['variant'])==('sogo','BROWSER'))
    key='sogo--workflow--web--browser'; names=sorted({row['adapter'],row['runner'],*row['runnerFiles']})
    closure=sha(''.join(f'{n}\t{sha((SUITE/n).read_bytes())}\n' for n in names).encode())
    module=root/'model-browser'; module.mkdir();shutil.copyfile(Path(__file__).with_name('sogo_model.cjs'),module/'index.js')
    # Non-executed public ELF, not a browser/image admission. The Playwright module is an I/O double.
    elf=Path('/usr/bin/true').resolve(); elfpin=sha(elf.read_bytes()); work=root/'private';work.mkdir(mode=0o700)
    r=subprocess.run([sys.executable,'-IB',SUITE/row['runner'],'--check-appliance-browser',key,sha(manifest),closure,
        elf,elfpin,root/'never',elf,elfpin,module,record,'--no-effects'],capture_output=True)
    assert r.returncode==1 and b'reviewed fresh groupware release' in r.stderr and not (root/'never').exists()
    a=SimpleNamespace(run=work,boot_seconds=2,runner_seconds=20,sogo=True,account_ui_readback=False,wikijs=False,searxng=False,private_owner_mail=False,
        planka_notice=record,playwright_module=module,chromium_sha256=elfpin)
    S=runpy.run_path(str(SUITE/'runners/guest_sogo.py')); g=tr['isolated'].__globals__
    site=b'12345678-1234-4234-a123-123456789abc'; policy=sha(raw); ca=b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
    pub=site+b'\n'+policy.encode()+b'\n'+sha(b'model-leaf').encode()+b'\n'+ca
    old_run=runpy.run_path
    def load(path,*args,**kw):
        v=old_run(path,*args,**kw)
        if Path(path).name=='guest_keycloak_browser.py':
            v.update(bind_namespace=lambda:None,empty_nss=lambda db:None,install_ca=lambda db,p:None,
                trust_context=lambda p:SimpleNamespace(wrap_socket=lambda sock,server_hostname:nullcontext(SimpleNamespace(
                    getpeercert=lambda binary_form=False:b'model-leaf' if binary_form else {'subjectAltName':(('DNS','groupware.p0.home.arpa'),)}))))
        return v
    def phase(name, wrong=False, recovery_write=False):
        wd=root/('wrong' if wrong else 'recovery-write' if recovery_write else name);wd.mkdir();cmd=tr['runner_command'](a,elf,name); handoff=pub
        if wrong:handoff=handoff.replace(site,b'12345678-1234-4234-a123-123456789abd')
        if name=='first-use':handoff+=b'b'*64+b'\n'+b'c'*64+b'\n'
        async def connect(*_):
            rx=asyncio.StreamReader();rx.feed_data(tr['HEADER'].pack(b'G' if name=='first-use' else b'J',0,len(handoff))+handoff)
            return rx,SimpleNamespace(close=lambda:None,wait_closed=AsyncMock())
        proc=SimpleNamespace(returncode=None)
        refused=[]
        async def child(*args,**kwargs):
            sub=args[args.index('--')+1:];assert list(sub)==cmd and Path(sub[2])==SUITE/'runners/guest_sogo.py'
            async def communicate(data):
                with patch.object(runpy,'run_path',load),patch('socket.create_connection',return_value=nullcontext(None)):
                    try:S['main'](sub[3:],io.BytesIO(data))
                    except (ValueError,RuntimeError):
                        assert wrong or recovery_write;refused.append('guest');proc.returncode=1;return
                proc.returncode=0
            proc.communicate=communicate;return proc
        ns=tr['witness_command'](a,wd,elf,name,work,policy,cmd); start=ns.index('--isolated')
        with patch.dict(g,namespace_setup=lambda *a:None,connect=connect),patch.object(asyncio,'start_server',AsyncMock(return_value=nullcontext())),patch.object(asyncio,'create_subprocess_exec',child),patch.object(sys,'argv',ns[start-1:]),redirect_stderr(io.StringIO()):
            status=tr['main']()
            if status:
                assert refused==['guest']
                if wrong:assert not (work/'sogo/reboot.intent').exists()
                else:assert recovery_write and (work/'sogo/restore.intent').exists() and not (work/'sogo/restore.witness').exists()
                return
            assert not (wrong or recovery_write)
    sealed={};original=None;source=None
    for host,label in tr['SEARCH_PHASE'].items():
        if host=='reboot':
            (module/'readonly').touch();source=(module/'model').read_bytes()
            phase(host,True)
        if host=='restore':
            # Independent model bytes, not a VM restore. No writes allowed by the model on either recovery.
            cloned=root/'cold-model';shutil.copytree(module,cloned);a.playwright_module=cloned
            # Independent negative fork. Never remove a failed intent or replay on the failed fork.
            positive=work;work=root/'refusal-custody';shutil.copytree(positive,work);a.run=work
            rejected=root/'reject-model';shutil.copytree(module,rejected);a.playwright_module=rejected
            (rejected/'recovery-compose').touch();phase(host,recovery_write=True)
            assert (rejected/'compose-refused').exists() and (rejected/'model').read_bytes()==source
            work=positive;a.run=work;a.playwright_module=cloned
        phase(host);pins=S['fingerprints'](work/'sogo');assert all(pins.get(k)==v for k,v in sealed.items());sealed=pins
        observed=S['checks'](work/'sogo',label,sha((work/'site-custody.json').read_bytes()))
        if original is None:original=observed
        else:assert observed==original and (a.playwright_module/'model').read_bytes()==source
    print('Offline host/worker/driver phases and wrong-site refusal verified; no appliance result.')

if __name__=='__main__':
    assert sys.flags.isolated and __debug__
    with tempfile.TemporaryDirectory(prefix='sogo-control-') as d:check(Path(d))

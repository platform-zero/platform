#!/usr/bin/python3
"""Planka callbacks for the v2 no-NIC lifecycle and its unprivileged browser namespace."""
if not __debug__:
    raise SystemExit('Optimized execution refused')
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import socket
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
KEY = 'planka--workflow--web--browser'
HOST = 'planka.p0.home.arpa'
PHASE = {'first-use':'install', 'reboot':'reboot', 'restore':'restore'}
HEX = r'[a-f0-9]{64}'
UUID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'


def need(ok):
    if not ok:
        raise ValueError('Planka custody or phase refused')


def record(v): return json.dumps(v, sort_keys=True, separators=(',', ':')).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def pin(s): return isinstance(s,str) and re.fullmatch(HEX,s)


def read(p, *, public=False):
    need(p.is_absolute() and p.resolve(strict=True)==p)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and
            (not s.st_mode & 0o022 if public else stat.S_IMODE(s.st_mode)==0o600) and 0<s.st_size<=49152)
        raw=f.read(49153);need(len(raw)==s.st_size);return raw


def save(p,raw):
    need(p.parent.resolve()==p.parent and 0<len(raw)<=49152)
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW,0o600),'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def policy(path):
    raw=read(path,public=True); lines=raw.decode().split('\n',9)
    need(len(lines)==10 and lines[:4]==['P0-COMMISSION-PLANKA1','owner-login=labowner','owner-email=labowner@p0.invalid','qbittorrent=accept-notice'])
    names=[];keys=[]
    for r,line in zip(('editor','nonmember'),lines[4:6]):
        m=re.fullmatch('planka-'+r+'=([a-z][a-z0-9]{2,23})',line);need(m);names.append(m[1])
    for r,line in zip(('setup','editor','nonmember'),lines[6:9]):
        m=re.fullmatch('planka-'+r+'-public-key=('+HEX+')',line);need(m);keys.append(m[1])
    need(len(set(names+['labowner']))==3 and len(set(keys))==3 and lines[9].strip() and
         not re.search(r'^(?:P0-COMMISSION-|wiki-|seafile-|planka-|owner-mail=|owner-login=|owner-email=|qbittorrent=)',lines[9],re.M) and
         not re.search(r'[\x00-\x09\x0b-\x1f\x7f<>]',lines[9]));return raw


def prepare(case,work,phase,commission):
    mode=PHASE[phase];root=work/'planka';need(case.binding['case']==KEY and re.fullmatch(UUID,case.id) and
        pin(case.pending) and sha(commission)==case.binding['policySha256'] and case.root/'vm'==work)
    if mode=='install':
        root.mkdir(mode=0o700);root.chmod(0o700);save(root/'original.policy',commission)
    need(read(root/'original.policy')==commission)
    source=None if mode=='install' else case.planka_original
    site=None if mode=='install' else case.original
    need(mode=='install' or (pin(source) and pin(site) and sha(read(work/'site-custody.json'))==site and sha(read(root/'planka-install-oracle.json'))==source))
    save(root/(mode+'.request.json'),record(dict(phase=mode,caseId=case.id,phaseIntent=case.pending,
         policySha256=sha(commission),originalPin=source,siteSha256=site)))


def unpack(raw,phase,policy_pin):
    need(isinstance(raw,bytes) and len(raw)<=16384);stage,site,p,leaf,ca=raw.split(b'\n',4)
    need(stage.decode()==phase and re.fullmatch(UUID,site.decode()) and p.decode()==policy_pin and pin(leaf.decode()) and
        len(ca)<=8192 and re.fullmatch(rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n',ca))
    return dict(siteId=site.decode(),policySha256=policy_pin,host=HOST,caSha256=sha(ca),leafDerSha256=leaf.decode()),ca


def drive(module,browser,mode,data=None):
    # Generic failure only. Never pass credentials/records as command arguments or inherit stdin.
    r=subprocess.run(['/usr/bin/node',str(HERE/'guest_planka_driver.cjs'),str(module),str(browser),mode],
        input=record(data) if data else b'',stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=1500,check=True)
    need(len(r.stdout)<=4096);return json.loads(r.stdout)


@contextmanager
def trusted(site,ca,module,browser,browser_pin):
    h=SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
    relay=SimpleNamespace(**runpy.run_path(str(HERE/'guest_https_relay.py')))
    h.bind_namespace();relay.admit_browser(browser,browser_pin,module)
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='planka-') as tmp,h.isolated_environment(Path(tmp)) as dbs:
        h.empty_nss(dbs);pem=Path(tmp)/'public.pem';pem.write_bytes(ca);ctx=h.trust_context(pem)
        with socket.create_connection(('127.0.0.1',443),timeout=8) as sock,ctx.wrap_socket(sock,server_hostname=HOST) as tls:
            need(('DNS',HOST) in tls.getpeercert()['subjectAltName'] and sha(tls.getpeercert(binary_form=True))==site['leafDerSha256'])
        need(drive(module,browser,'untrusted')=={'untrusted':True})
        for db in dbs: h.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n','planka-site','-t','C,,','-i',pem)
        yield


def verify_phase_request(root,mode,r):
    outer=root.parent.parent
    phase=next(k for k,v in PHASE.items() if v==mode)
    intent=read(outer/(phase+'-intent.json')); link=json.loads(intent)
    raw=read(outer/'case-intent.json'); case=json.loads(raw)
    need(sha(intent)==r['phaseIntent'] and link['caseIntentSha256']==sha(raw) and link['phase']==phase and
         case['case']==KEY and case['origin']=='https://'+HOST+'/' and
         link['invocationId']==r['caseId']==case['invocationId'] and case['policySha256']==r['policySha256'])
    if mode!='install':
        src=read(outer/'install-result.json');result=json.loads(src)
        need(sha(src)==link['installResultSha256'] and result['case']==KEY and result['invocationId']==r['caseId'] and
             result['phase']=='INSTALL' and result['siteOracleSha256']==r['siteSha256'] and
             result['originalPlankaOracleSha256']==r['originalPin'])


def checked(root,mode):
    req=read(root/(mode+'.request.json'));r=json.loads(req);site=read(root.parent/'site-custody.json');s=sha(site)
    verify_phase_request(root,mode,r)
    raw=read(root/'planka-install-oracle.json');o=json.loads(raw);p=sha(raw)
    need(r['phase']==mode and (mode=='install' or (s==r['siteSha256'] and p==r['originalPin'])) and
         json.loads(site)['policySha256']==r['policySha256'] and pin(o['custody']) and pin(o['delivery']) and
         all(re.fullmatch('[1-9][0-9]{0,19}',o[k]) for k in ('boardId','projectId','cardId','doneId','todoId','commentId','editorId','nonmemberId')) and
         o['editorId']!=o['nonmemberId'] and o['doneId']!=o['todoId'] and o['name']=='shift-'+sha(r['caseId'].encode())[:16])
    views=[dict(actorId=i,boardId=o['boardId'],cardId=o['cardId'],decision=d) for i,d in
           [(o['editorId'],'original-in-done'),(o['nonmemberId'],'signed-in-refusal'),(None,'login-required')]]
    evidence=read(root/(mode+'.observation.json'));need(evidence==record(dict(site=s,request=sha(req),pin=p,views=views)))
    return p,sha(evidence)


def worker(mode,root,policy_pin,module,browser,browser_pin,raw):
    need(mode in PHASE.values() and root.name=='planka' and root.resolve(strict=True)==root and
         stat.S_IMODE(root.stat().st_mode)==0o700 and root.stat().st_uid==os.getuid())
    req=read(root/(mode+'.request.json'));r=json.loads(req);policy_bytes=read(root/'original.policy')
    need(r['phase']==mode and pin(r['phaseIntent']) and re.fullmatch(UUID,r['caseId']) and policy_pin==r['policySha256']==sha(policy_bytes))
    verify_phase_request(root,mode,r)
    site,ca=unpack(raw,mode,policy_pin);sitebytes=record(site);s=sha(sitebytes);sitefile=root.parent/'site-custody.json'
    if mode=='install': need(r['originalPin'] is None and r['siteSha256'] is None);save(sitefile,sitebytes)
    else: need(read(sitefile)==sitebytes and s==r['siteSha256'] and r['originalPin']==sha(read(root/'planka-install-oracle.json')))
    with trusted(site,ca,module,browser,browser_pin):
        result=drive(module,browser,'run',dict(binding=dict(service=KEY,caseId=r['caseId'],policySha256=policy_pin,siteSha256=s),
             root=str(root),phase=mode,originalPin=r['originalPin'],policy=base64.b64encode(policy_bytes).decode()))
    need(set(result)=={'pin','views'});save(root/(mode+'.observation.json'),record(dict(request=sha(req),site=s,**result)));checked(root,mode)


if __name__=='__main__':
    try:
        need(sys.flags.isolated and len(sys.argv)==7)
        worker(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6],sys.stdin.buffer.read(16385))
    except Exception: sys.exit('Planka phase refused; retain the one-use intent')

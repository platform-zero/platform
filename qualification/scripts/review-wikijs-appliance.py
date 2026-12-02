#!/usr/bin/env python3
"""Offline reviewer for a finished single-run handbook case. Digests and bounded statuses only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

KEY = 'wikijs--workflow--web--browser'
IMAGE = 'fa5b4614b8739382f5cb32f5202140d5403d32c9b91043afab1fff8e1e0a3e8f'
SCOPED_IMAGE = '0265cc3e8d51945efe6b1befdf06edc76d8fbad27f87572724e5e935547de8f1'
ROLES = {'member-a','member-b','nonmember'}

def require(ok):
    if not ok: raise ValueError('invalid witness')

def sha(b): return hashlib.sha256(b).hexdigest()

def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def review(case, image, manifest):
    require(case.is_absolute() and case.resolve(strict=True)==case and stat.S_IMODE(case.stat().st_mode)==0o700 and not os.path.lexists(case/'stopped.json'))
    def raw(n):
        p=case/n; s=p.lstat(); require(p.resolve()==p and stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_uid==os.getuid() and s.st_nlink==1 and 0<s.st_size<=16384)
        return p.read_bytes()
    def get(n):
        b=raw(n);return json.loads(b),sha(b)
    bound,inv_hash=get('case-intent.json'); doc=json.loads(manifest.read_bytes()); row,=[r for r in doc['applianceCases'] if r['serviceId']=='wikijs' and r['variant']=='BROWSER']; files=sorted({row['runner'],row['adapter'],*row['runnerFiles']});suite=manifest.parent.parent
    require(bound['sourceClosureSha256']==sha(''.join(f'{f}\t{digest(suite/f)}\n' for f in files).encode()) and bound['manifestSha256']==digest(manifest) and bound['case']==KEY and bound['origin']==row['url']=='https://wiki.p0.home.arpa/' and bound['mode']=='scoped-appliance-browser')
    recovery_pin=None
    if bound.get('recoveryKeyProvisioning') is not None:
        require(bound['recoveryKeyProvisioning']=='first-start-v1')
        recovery,recovery_pin=get('recovery-binding.json');vm_binding,_=get('vm/recovery-binding.json')
        site_id,recipient=recovery['siteUuid'],recovery['recipient']
        require(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',site_id) and re.fullmatch(r'age1[0-9a-z]{58}',recipient) and
                vm_binding=={'schemaVersion':1,'siteUuid':site_id,'recipient':recipient,'recipientSha256':sha(recipient.encode('ascii'))} and
                recovery=={**vm_binding,'caseIntentSha256':inv_hash})
    if bound['imageSha256']==SCOPED_IMAGE:
        require(recovery_pin is not None and bound['wikiNoticeFreePolicySha256']==sha(b'owner-email\nowner-login\n') and
                bound['policySha256']=='a2091d0b16d1c639e08a222ebff4fb5008f2f5f3144f68c2982d60e06685ca58')
    else:
        require(bound['imageSha256']==IMAGE and 'wikiNoticeFreePolicySha256' not in bound)
    site,site_hash=get('vm/site-custody.json');require(site['policySha256']==bound['policySha256'] and set(site['subjects'])==ROLES and len(set(site['subjects'].values()))==3 and set(site['origins'])=={'wiki.p0.home.arpa','auth.p0.home.arpa'})
    actors=case/'vm/wikijs'; actions={'home','publish','improve'}|{r+'-'+a for r in ROLES for a in ('first-use','redeem')}
    require({p.name for p in actors.glob('*.intent')}=={a+'.intent' for a in actions} and not list(actors.glob('*.stop')))
    for a in actions: require(raw('vm/wikijs/'+a+'.intent')==f'wiki-install-v1\n{a}\n'.encode())
    oracle=raw('vm/wikijs/source-oracle').decode();require(re.fullmatch('[a-f0-9]{64}',oracle)); install=None;seen=set();pins=[]
    for name,phase,packet in [('first-use','install','install-result.json'),('reboot','reboot','reboot-check.json'),('restore','restore','restore-result.json')]:
        first=phase=='install';i,ih=get(name+'-intent.json');r,rh=get(packet);u,uh=get(f'vm/wikijs/{phase}.result.json');j,jh=get(f'vm/wikijs/{phase}.intent.json');v,_=get(f'vm/{name}/verified.json')
        require(i.get('recoveryBindingSha256')==recovery_pin)
        require(i['caseIntentSha256']==inv_hash and i['phase']==name and i['invocationId']==bound['invocationId']==r['invocationId'] and r['case']==KEY and r['phaseIntentSha256']==ih and r['strictUiWitnessSha256']==uh and r['siteOracleSha256']==site_hash and r['originalHandbookOracleSha256']==oracle)
        require(u=={'phase':phase,'intentSha256':jh,'originalOracle':oracle,'checked':['neutral-home','two-original-authors','unlinked-search','verified-nonmember-admission-denied','anonymous-denied']} and j=={'phase':phase,'siteSha256':site_hash,'originalOracle':None if first else oracle} and uh not in seen);seen.add(uh)
        require(v=={'phase':name,'policyInjected':first,'nativeInitializersSettled':True,'cleanShutdown':True,'offlineFsck':True,'originalWikiOracle':oracle})
        if not first: require(i['installResultSha256']==install)
        if phase!='reboot': require(r['phase']==phase.upper() and r['assertions']==dict.fromkeys(row['assertions' if first else 'restoreAssertions'],True))
        if first: install=rh
        if phase=='restore': require(r['sourceInstallSha256']==install)
        pins.append(rh)
    source=case/'vm/site.raw'; restored=case/'vm/restored.raw'; enc=case/'vm/site.age'
    require(not source.samefile(restored) and source.stat().st_size==restored.stat().st_size>0 and enc.stat().st_size>=source.stat().st_size)
    require(digest(source)==r['stoppedSourceSha256'] and bound['imageSha256']==digest(image) and not image.stat().st_mode&0o222)
    return pins

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',type=Path);p.add_argument('image',type=Path);args=p.parse_args()
    try: pins=review(args.case,args.image,Path(__file__).resolve().parents[1]/'cases/manifest.json')
    except Exception: sys.exit('NOT QUALIFIED: incomplete or inconsistent handbook case')
    for label,pin in zip(('INSTALL','reboot','RESTORE'),pins): print(label,pin)
    print('PASS: independently linked scoped handbook appliance receipts')

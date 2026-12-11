#!/usr/bin/env python3
"""Independently check a finished Kopia manual run, offline; never open keys or boot a disk."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

PIN = re.compile('[a-f0-9]{64}')
BODY = b'P0 manual recovery qualification: original quiesced export.\n'
PHASES = ('install', 'reboot', 'restore')


def need(ok):
    if not ok: raise ValueError('Kopia review refused')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open('rb') as file: return hashlib.file_digest(file, 'sha256').hexdigest()


def review(run, image, image_pin):
    need(run.is_absolute() and run.resolve(strict=True)==run and stat.S_IMODE(run.stat().st_mode)==0o700 and
         run.stat().st_uid==os.getuid() and not os.path.lexists(run/'stopped.json') and
         image.resolve(strict=True)==image and image.is_file() and not image.stat().st_mode&0o222 and digest(image)==image_pin)
    def private(name):
        p=run/name; s=p.lstat()
        need(stat.S_ISREG(s.st_mode) and p.resolve()==p and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600)
        return p
    def data(name):
        p=private(name); need(0<p.stat().st_size<=8192); return p.read_bytes()
    def record(name):
        b=data(name); return json.loads(b),sha(b)
    def fsread(disk,path):
        # Fixed paths on the stopped disks, not arbitrary user data. No mount/write mode.
        read=subprocess.run(['/usr/sbin/debugfs','-R','cat '+path,disk],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=30).stdout
        need(len(read)<=1024);return read
    case, casehash=record('case.intent')
    observer=Path(__file__).resolve().with_name('kopia-manual-lifecycle.sh')
    base={'case':'kopia-manual','imageSha256':image_pin,'applianceBrowser':False,'observerSha256':digest(observer)}
    modern={'recoveryKeyProvisioning':'first-start-v1'}
    need(case in (base,{**base,**modern}))
    binding_link={}
    if case != base:
        bound,pin=record('recovery-binding.json')
        site,recipient=bound['siteUuid'],bound['recipient']
        need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',site) and
             re.fullmatch(r'age1[0-9a-z]{58}',recipient) and bound=={'schemaVersion':1,'siteUuid':site,
             'recipient':recipient,'recipientSha256':sha(recipient.encode('ascii'))})
        expected,_=record('recovery-intent.json')
        old_intent={'schemaVersion':1,'siteUuid':site}
        if expected!=old_intent:
            claim=expected.get('claimNonce')
            need(isinstance(claim,str) and PIN.fullmatch(claim) and
                 expected=={'schemaVersion':2,'siteUuid':site,'claimNonce':claim})
        binding_link={'recoveryBindingSha256':pin}
    prior, original = casehash, None
    out=[]
    for phase in PHASES:
        intent, h=record(phase+'.intent')
        need(intent=={'caseIntentSha256':casehash,'phase':phase,'previousReceiptSha256':prior,**binding_link})
        r,rh=record(phase+'.receipt'); x=r['originalSnapshotAndRepositorySha256']
        if original is None:original=x
        need(PIN.fullmatch(x) and x==original)
        need(data(phase+'.witness')==f'P0-KOPIA done {phase} {x}\n'.encode())
        need(data(phase+'.shutdown')==b'P0-TRANSPORT site-unmounted\nP0-TRANSPORT system-power-off\n')
        extra={}
        if phase=='restore':
            sp=r['stoppedSourceSha256']; need(PIN.fullmatch(sp)); extra={'stoppedSourceSha256':sp,
                'independentEncryptedRestore':True,'originalBytesRecovered':True}
        need(r=={'phase':phase,'phaseIntentSha256':h,'previousReceiptSha256':prior,'imageSha256':image_pin,
                 'originalSnapshotAndRepositorySha256':original,'noCommissioningPolicy':True,'cleanShutdown':True,
                 'offlineFsck':True,**extra})
        out.append((phase,rh)); prior=rh
    source,copy,archive=map(private,('site.raw','restored.raw','site.age'))
    need(not source.samefile(copy) and source.stat().st_size==copy.stat().st_size>0 and digest(source)==sp)
    with archive.open('rb') as enc: need(enc.readline(64)==b'age-encryption.org/v1\n')
    intent_path='/kopia-manual-qualification/'
    for p in (source,copy):
        subprocess.run(['/usr/sbin/e2fsck','-fn',p],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,timeout=120,check=True)
        need(fsread(p,intent_path+'snapshot.intent')==sha(BODY).encode()+b'\n')
        need(fsread(p,intent_path+'original')==original.encode()+b'\n')
        need(fsread(p,'/commission.policy')==b'')
    # An empty result from debugfs cat is not proof of absence. Positively list
    # the staging directories on the two stopped disks; neither may retain the export.
    for disk, children in ((source,set()),(copy,{b'proven'})):
        listing=subprocess.run(['/usr/sbin/debugfs','-R','ls -p /kopia-staging',disk],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True).stdout
        need(0<len(listing)<=4096)
        names=set()
        for line in listing.splitlines():
            if not line: continue
            fields=line.split(b'/'); need(len(fields)>=7 and fields[1].isdigit())
            if int(fields[1]): names.add(fields[5])
        need(names=={b'.',b'..'}|children)
    recovered='/kopia-staging/proven/recovered/source'
    need(fsread(copy,recovered)==BODY)
    need(digest(source)==sp and digest(image)==image_pin)
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('run',type=Path);p.add_argument('image',type=Path);p.add_argument('sha256');a=p.parse_args()
    try: result=review(a.run,a.image,a.sha256)
    except Exception: sys.exit('NOT QUALIFIED: incomplete or inconsistent manual Kopia receipts')
    for phase,pin in result: print(phase,pin)
    print('PASS: independently linked native Kopia manual receipts and recovered original bytes')

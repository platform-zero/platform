#!/usr/bin/python3 -IB
"""Trusted local commissioning input only. No application grants or access tokens in a lane."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from accounts import validate
from actor import bind, identify


def main():
    if os.geteuid()!=0 or not os.path.ismount('/work') or not os.path.ismount('/run'):
        raise PermissionError('expected guest root')
    os.umask(0o077)
    raw=sys.stdin.buffer.read(49153)
    if len(raw)>49152: raise ValueError('oversized admission')
    data=json.loads(raw)
    if (set(data)!={'owner','lane','name','client','proof','operation'}
            or data['operation'] not in ('commission','return','withdraw')
            or not re.fullmatch('[a-z][a-z0-9-]{0,30}',data['name'])):
        raise ValueError('unexpected delivery')
    with open('/run/workplace/control.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        rows=validate(json.loads(Path('/work/accounts.json').read_bytes()))
        owner=data['owner']
        row,=[r for r in rows if r['enabled'] and owner=={'issuer':r['issuer'],'sub':r['sub']}]
        policy=json.loads(Path('/work/ssh/policy.json').read_bytes())
        subject=identify(policy,data['client'],data['proof'])
        if any(r['issuer']==subject['issuer'] and r['sub']==subject['sub'] for r in rows):
            raise PermissionError('human principal')
        lane=data['lane']
        root=Path('/work/actors')
        if data['operation']=='commission': root.mkdir(exist_ok=True,mode=0o700)
        # An interrupted initial delivery leaves a binding for explicit return, not re-commissioning.
        bind(root,lane,owner,subject,returning=data['operation']!='commission')
        public={'lane':lane,**subject} if data['operation']!='withdraw' else {'lane':lane,'withdraw':True}
        # Resolve Podman labels and write only as the account, not as root following user paths.
        subprocess.run(['/usr/sbin/runuser','-u',row['name'],'--','/usr/bin/env','-i',
                        'HOME=/work/home/'+row['name'],'USER='+row['name'],'PATH=/usr/bin:/bin',
                        'XDG_RUNTIME_DIR=/run/user/'+str(row['uid']),
                        '/usr/local/bin/worklane','--project',data['name'],lane],
                       input=json.dumps(public).encode(),check=True,timeout=75,cwd='/',
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


if __name__=='__main__':
    try: main()
    except Exception as exc: raise SystemExit('workload delivery refused: '+type(exc).__name__) from None

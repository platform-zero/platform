#!/usr/bin/python3 -IB
"""Accept only an account-bound, short-lived Bedrock bearer lease from a trusted issuer.

Local administrative input, never a lane command. Durable provider enrollment and
refresh are external. No shared account, token cache on disk, or proxy for prompts.
"""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time


def prepare(root, uid):
    root.mkdir(exist_ok=True,mode=0o711)
    root.chmod(0o711)
    folder = root / str(uid)
    folder.mkdir(exist_ok=True, mode=0o700)
    os.chown(folder, 0, uid)
    folder.chmod(0o750)
    return folder


def lease(row, request, now):
    if (not row['enabled'] or request['issuer'] != row['issuer'] or request['subject'] != row['sub']
            or request['provider'] != 'amazon-bedrock' or set(request) != {
                'issuer','subject','provider','region','expires','bearer'}):
        raise PermissionError('wrong account or adapter')
    if (type(request['expires']) is not int or not now+15 < request['expires'] <= now+3600
            or not re.fullmatch(r'[a-z]{2}-[a-z]+-[1-9]',request['region'])
            or not re.fullmatch(r'ABSK[A-Za-z0-9+/=_-]{32,16384}',request['bearer'])):
        raise ValueError('invalid session')
    return {k:request[k] for k in ('provider','region','expires','bearer')}


def publish(folder, uid, value):
    with tempfile.NamedTemporaryFile(dir=folder, mode='w', delete=False) as f:
        path=Path(f.name)
        try:
            json.dump(value,f)
            f.flush()
            os.fchown(f.fileno(),0,uid)
            os.fchmod(f.fileno(),0o640)
            os.replace(path,folder/'bedrock.json')
        finally:
            path.unlink(missing_ok=True)


def main():
    import fcntl
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from accounts import validate
    os.umask(0o077)
    if os.geteuid() or not os.path.ismount('/work') or not os.path.ismount('/run'):
        raise PermissionError('invalid guest')
    request=json.loads(sys.stdin.buffer.read(32769))
    with open('/run/workplace/control.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        rows=validate(json.loads(Path('/work/accounts.json').read_bytes()))
        row,=[r for r in rows if (r['issuer'],r['sub'])==(request['issuer'],request['subject'])]
        folder=prepare(Path('/run/workplace/providers'),row['uid'])
        if request=={'issuer':row['issuer'],'subject':row['sub'],'revoke':'amazon-bedrock'}:
            (folder/'bedrock.json').unlink(missing_ok=True)
        else:
            publish(folder,row['uid'],lease(row,request,int(time.time())))


if __name__=='__main__':
    try:
        main()
    except Exception:
        raise SystemExit('provider delivery refused') from None

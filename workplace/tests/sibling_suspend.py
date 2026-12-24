"""Disposable owner-only suspension fixture. No listener, command input or signing key."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys

sys.path.insert(0,'/usr/local/lib/workplace')
from accounts import assurance, read_roster


def suspend():
    if os.geteuid() or not os.path.ismount('/work') or Path('/work/ssh/policy.json').exists():
        raise PermissionError('not a disposable installation')
    rows=read_roster()
    pins=read_roster(Path('/work/peer/assurance.json'))
    owner=dict(name='caowner',uid=10000,issuer='https://issuer.invalid/realms/fixture',
               sub='disposable-caowner',enabled=True)
    if sys.argv[1:] in (['issued'],['private-cycle']):
        import runpy
        directory=Path(os.environ['CREDENTIALS_DIRECTORY'])
        if not Path('/run/workplace/disposable-sibling').is_file():
            raise PermissionError('not an isolated issuer cycle')
        checks=runpy.run_path(str(directory/'cycle-check'))
        checks['check_network'](directory)
        checks['issued_owner'](rows,pins,(directory/'cycle-pins').read_bytes())
        owner=rows[0]
    elif sys.argv[1:]:raise PermissionError('unexpected authority')
    if (len(rows)!=3 or rows[0]!=owner or set(assurance(rows,pins))!={'caowner','capeer'}
            or pins!=rows[:2] or rows[2]['enabled']):
        raise PermissionError('wrong suspension fixture')
    # Only the synthetic owner can signal withdrawal. Even pathname resolution
    # inside a lane home runs without privilege. Never read a user-supplied ID.
    waiter='''
from pathlib import Path
import time
root=Path('/work/home/caowner/.local/share/worklane')
while not any(root.glob('*/home/.withdraw-assurance')): time.sleep(.25)
'''
    sp.run(['setpriv','--reuid=10000','--regid=10000','--clear-groups','--no-new-privs',
            sys.executable,'-IB','-c',waiter],check=True,timeout=900,stdin=sp.DEVNULL)
    request={k:owner[k] for k in ('issuer','sub')}
    sp.run([sys.executable,'-IB','/usr/local/lib/workplace/enroll.py','suspend'],
           input=json.dumps(request).encode(),check=True,timeout=60,stdout=sp.DEVNULL)
    if read_roster()!=[dict(owner,enabled=False),*rows[1:]]:
        raise RuntimeError('unexpected suspension state')


if __name__=='__main__': suspend()

"""One fixed, synthetic provider lease cycle. Only on a disposable sibling boot."""
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time


OWNER=dict(name='caowner',uid=10000,issuer='https://issuer.invalid/realms/fixture',
           sub='disposable-caowner',enabled=True)


def authority(rows,pins):
    if (len(rows)!=3 or rows[0]!=OWNER or pins!=rows[:2] or rows[2]['enabled'] or
            rows[1]!=dict(OWNER,name='capeer',uid=10001,sub='disposable-capeer')):
        raise PermissionError('wrong disposable provider fixture')
    return dict(issuer=OWNER['issuer'],subject=OWNER['sub'])


def issued_owner(rows,pins,original):
    # A different rehearsal: the exact, independently supplied MFA roster,
    # never whatever account happens to own a lane or sent a marker.
    from uuid import UUID
    if (len(rows)!=3 or json.dumps(rows).encode()!=original or pins!=rows[:2]):
        raise PermissionError('changed cycle identities')
    for uid,(name,row) in enumerate(zip(('caowner','capeer','excluded'),rows,strict=True),10000):
        if row!=dict(name=name,uid=uid,issuer='https://localhost:18443/realms/workplace',
                     sub=str(UUID(row['sub'])),enabled=name!='excluded'):
            raise PermissionError('wrong cycle actor')
    if len({row['sub'] for row in rows})!=3:raise PermissionError('shared cycle actor')
    return dict(issuer=rows[0]['issuer'],subject=rows[0]['sub'])


def check_network(directory):
    profile=Path('/work/peer/network.json')
    if sys.argv[1:]!=['private-cycle']:
        if os.path.lexists(profile):raise PermissionError('separate network fixture required')
        return
    expected=(directory/'cycle-network').read_bytes()
    if (profile.is_symlink() or not profile.is_file() or profile.read_bytes()!=expected or
            json.loads(expected)['internet'] is not None or not Path('/run/workplace/cycle-isolated').is_file()):
        raise PermissionError('offline cycle required')


def wait(step):
    # Never resolve an account-controlled path with elevated privileges. The
    # marker has no contents, destination, provider, credential or recipient.
    script='''
from pathlib import Path
import sys,time
root=Path('/work/home/caowner/.local/share/worklane')
while not any(root.glob('*/home/.agent-'+sys.argv[1])): time.sleep(.25)
'''
    sp.run(['setpriv','--reuid=10000','--regid=10000','--clear-groups','--no-new-privs',
            sys.executable,'-IB','-c',script,step],stdin=sp.DEVNULL,check=True,timeout=500)


def cycle(check,deliver):
    identity=check()
    try:
        for step in ('issue','renew'):
            wait(step)
            if check()!=identity:raise PermissionError('changed fixture')
            deliver(dict(identity,provider='amazon-bedrock',region='us-east-1',expires=int(time.time())+600,
                         bearer='ABSK'+secrets.token_urlsafe(36)))
        wait('clear')
    finally:
        deliver(dict(identity,revoke='amazon-bedrock'))


def main():
    sys.path.insert(0,'/usr/local/lib/workplace')
    from accounts import assurance,read_roster
    def check():
        if (os.geteuid() or not os.path.ismount('/work') or not os.path.ismount('/run') or
                not Path('/run/workplace/disposable-sibling').is_file() or
                Path('/work/ssh/policy.json').exists()):
            raise PermissionError('isolated sibling required')
        check_network(Path(os.environ['CREDENTIALS_DIRECTORY']))
        rows=read_roster();pins=read_roster(Path('/work/peer/assurance.json'))
        if set(assurance(rows,pins))!={'caowner','capeer'}:raise PermissionError('unbound provider account')
        if sys.argv[1:] in (['issued'],['private-cycle']):
            return issued_owner(rows,pins,(Path(os.environ['CREDENTIALS_DIRECTORY'])/'cycle-pins').read_bytes())
        if sys.argv[1:]:raise PermissionError('unexpected authority')
        return authority(rows,pins)
    def deliver(record):
        sp.run([sys.executable,'-IB','/usr/local/lib/workplace/provider.py'],input=json.dumps(record).encode(),
               check=True,timeout=15,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    cycle(check,deliver)


if __name__=='__main__':main()

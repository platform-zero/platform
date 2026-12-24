"""Native execution adapter for shared_vm.Session. One Services site, no fixture replay."""
import hashlib
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace

from contextlib import contextmanager
from native import ClientExit,run_client
from paired_board import lane_bindings,exercise as board
from paired_search import exercise as search
from review import collect
from workplace_plan import SCOPED,HANDOFFS


def mail(access,bindings,site):
    from delivery import deliver
    accounts={}
    for role,user in [('owner','postwriter'),('reader','postreader')]:
        value=(site/(role+'-native')).read_text()
        match=re.fullmatch('login='+user+r'\ninitial-password=([a-f0-9]{64})\n',value)
        if not match: raise PermissionError('wrong local mailbox')
        accounts[user]=match[1]
    def invoke(user,args,body=None):
        name={'postwriter':'research','postreader':'parked'}[user]
        binding=bindings[name]
        grant=dict(service='stalwart',username=user+'@p0.home.arpa',token=accounts[user],
                   origin='smtps://mail:2465' if body else 'imaps://mail:2993')
        return access.request('native-test',name=name,actor=binding['actor'],lane=binding['lane'],
                              grant=grant,args=args,body=body)
    def inbox(user,mid=None):
        return invoke(user,['inbox']+(['--message-id',mid] if mid else []))['result']
    def submit(**fields): return invoke('postwriter',['send'],fields)
    receipt=deliver(inbox,submit,'postwriter',reader='postreader')
    with (site/'envelope-result').open('a') as output:
        print(json.dumps(receipt),file=output)


@contextmanager
def independent(session,index,suite,name,failures):
    # Only advance after the shared observer consumed the matching end frame.
    # Never repeat client actions, repair the site or resume a broken channel.
    from shared_vm import CaseFailure
    try:
        with session.handoff(index,suite,workplace=True) as current:
            try:
                yield current
            except ClientExit:
                raise CaseFailure('client-exit') from None
    except CaseFailure as exc:
        if exc.args not in [('client-exit',),('handoff-close','missing-guest-witness')]: raise
        failures.append(name)
        print('Shared Workplace witness FAILED:',name,exc.args[0],flush=True)
    else:
        print('Shared Workplace witness complete:',name,flush=True)


def exercise(access,env,broker,session):
    search(access,env,broker)
    applications(access,session)


def applications(access,session,*,observed=lambda name: None):
    bindings=lane_bindings(access)
    lane=access,bindings['research']
    site=SimpleNamespace(review_dir=Path.cwd()/'screenshots',review_image=None)
    index=1
    failures=[]
    owner=None
    # Match the observer order, using the original application role directories.
    for name in HANDOFFS:
        suite='localmail-direct' if name=='stalwart' else SCOPED[name]
        print('Shared Workplace handoff:',name,flush=True)
        with independent(session,index,suite,name,failures) as current:
            current.update(PW_JOURNEY_SITE='scoped-arpa',PW_REVIEW_KIND='web',P0_NATIVE_PYTHON=sys.executable)
            private=Path(current['PW_SITE'])
            if name in ('homeassistant','jellyfin','mastodon'):
                # The browser setup witness, never the lane. Do not offer an
                # initial password or mailbox to a returning Keycloak owner.
                initial=private/'owner-issuer'
                if not owner or hashlib.sha256(initial.read_bytes()).digest()!=owner[0]:
                    raise PermissionError('different setup principal')
                initial.unlink()
                (private/'owner-mailbox').unlink()
                with initial.open('xb') as output: output.write(owner[1])
                current['PW_WORKPLACE_OWNER']='return'
            if name=='planka':
                initial=(private/'owner-issuer').read_bytes()
                if not initial.startswith(b'login=labowner\n'): raise PermissionError('unexpected setup principal')
                board(access,dict(current,PW_WORKPLACE_OWNER='enroll'),integrated=True)
                owner=hashlib.sha256(initial).digest(),(private/'owner-return').read_bytes()
                del initial
            elif name=='stalwart':
                mail(access,bindings,Path(current['PW_SITE']))
                run_client(name,dict(current,PW_SOGO_DELIVERY='paired-native'),site,index,collect)
                # DAV uses the sender's own address book and the same independent outsider.
                run_client('sogo',current,site,index+1,collect,lane=lane)
            else:
                if name=='seafile': current['PW_FILES_MODE']='sso'
                run_client(name,current,site,index+int(index>6),collect,lane=lane)
        # Only after the corresponding private FULL-END including any guest
        # readback. Neither of the mail clients can certify an incomplete pair.
        if name not in failures:
            observed(name)
            if name=='stalwart': observed('sogo')
        index+=1
    access.ensure_time('alice',90)
    if failures: raise RuntimeError('incomplete native witnesses: '+', '.join(failures))

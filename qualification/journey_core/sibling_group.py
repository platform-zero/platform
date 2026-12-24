"""One mixed Services site and two pinned sibling lanes.

Only native handoffs are covered here. The integrated authority alone adds
search. Never advance or replay after a partial handoff.
"""
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import tempfile
import sys
import time
from uuid import UUID

from journey_registry import unique
from workplace_plan import (HANDOFFS, INTEGRATED_CYCLE, INTEGRATED_HANDOFFS, LANE_SETUP, NATIVE, PRIVATE_CYCLE,
                            PRIVATE_NATIVE, SEARCH, native_order, sibling_site, sibling_suite)


SITE=Path('/var/lib/p0')
ISSUER_RETURN=('homeassistant','jellyfin','mastodon')


def reviewed(app,env,*,lane=None):
    # Inside the restricted OCI only. Validate and rotate each checkpoint
    # before reusing the temporary mail directory. Never export screenshots.
    from native import run_client
    from review import collect
    from types import SimpleNamespace
    with tempfile.TemporaryDirectory(dir=env['PW_SITE']) as directory:
        site=SimpleNamespace(review_dir=Path(directory),review_image=None)
        def checkpoint(*args):
            (Path(env['PW_SITE'])/'phase').write_text('checkpoint')
            collect(*args)
        run_client(app,env,site,native_order('private').index(app),checkpoint,lane=lane)


def read_lanes(raw):
    value=json.loads(raw,object_pairs_hook=unique)
    if (not isinstance(value,dict) or set(value)!={'caowner','capeer'} or len(set(value.values()))!=2 or
            any(str(UUID(v))!=v or UUID(v).version!=4 for v in value.values())):
        raise PermissionError('invalid original Worklanes')
    return value


def handback(path,uid,*,limit=4096):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        meta=os.fstat(stream.fileno())
        if (meta.st_mode!=stat.S_IFREG|0o600 or meta.st_nlink!=1 or meta.st_uid!=uid or not 0<meta.st_size<=limit):
            raise PermissionError('unsafe client handback')
        raw=stream.read(limit+1)
        if len(raw)!=meta.st_size or not os.path.samestat(meta,path.lstat()):raise PermissionError('changed handback')
        return raw


def owner_return(raw):
    value=json.loads(raw,object_pairs_hook=unique)
    if (len(raw)>=1024 or not isinstance(value,dict) or set(value)!={'password','secret','lastCode'} or
            not re.fullmatch('[!-~]{16,256}',value['password']) or
            not re.fullmatch('[A-Z2-7]{16,128}',value['secret'].replace(' ','').upper()) or not re.fullmatch('[0-9]{6}',value['lastCode'])):
        raise PermissionError('incomplete returning owner')
    return raw


def authority(folder,site,plan,mode=PRIVATE_NATIVE):
    from lane_cycle import requirements
    from lane_group import contracts
    keys=('p0-ca-sibling','p0-ca-journey','p0-ca-disruptive','p0-commission-v1','p0-ca-disposable')
    upstream=mode==INTEGRATED_CYCLE
    if upstream:keys+=('p0-ca-search',)
    data={key:(folder/key).read_bytes() for key in keys}
    if (mode not in (INTEGRATED_CYCLE,PRIVATE_CYCLE,PRIVATE_NATIVE) or not sibling_site(mode,data) or
            data['p0-commission-v1']!=(site/'commission.policy').read_bytes() or os.path.lexists('/usr/share/p0/domain.json') or
            any(os.path.lexists(p)!=upstream for p in (folder/'p0-ca-search','/dev/virtio-ports/net.p0.search'))):
        raise PermissionError('private native handoffs not commissioned')
    # This is the ordered graph contract, not a nested image or execution request.
    if upstream:
        from search_case import approved
        if not approved():raise PermissionError('missing integrated connector witness')
    group='integrated' if upstream else 'private'
    rows=requirements(group)
    contracts(group,json.loads(plan,object_pairs_hook=unique)['functional'],rows)
    return data


def certificates(root):
    # Sign once after the mixed site has started. These are fixture identities,
    # not an issuer login. The private CA is never copied to a client directory.
    accounts=('caowner','capeer')
    sp.run(['tar','-C',root,'-xf','/dev/vdc','disposable-ca','pins.json','known',*accounts],check=True,timeout=10)
    expected=[dict(name=user,uid=uid,enabled=user!='excluded',issuer='https://issuer.invalid/realms/fixture',
                   sub='disposable-'+user) for uid,user in enumerate((*accounts,'excluded'),10000)]
    if json.loads((root/'pins.json').read_bytes(),object_pairs_hook=unique)!=expected:
        raise PermissionError('wrong independent sibling pins')
    for user,row in zip(accounts,expected):
        public=sp.check_output(['ssh-keygen','-y','-P','','-f',user],cwd=root,timeout=5,stderr=sp.DEVNULL)
        if not re.fullmatch(rb'ssh-ed25519 [A-Za-z0-9+/]{68}(?: disposable)?\n',public):
            raise PermissionError('unexpected sibling key')
        with (root/(user+'.pub')).open('xb') as out:out.write(public)
        principal='wp-'+hashlib.sha256((row['issuer']+'\0'+row['sub']).encode()).hexdigest()
        sp.run(['ssh-keygen','-q','-s','disposable-ca','-I','private-native','-n',principal,
                '-V','-10s:+30m','-O','clear',user+'.pub'],cwd=root,check=True,timeout=5,stdin=sp.DEVNULL,stderr=sp.DEVNULL)
    (root/'disposable-ca').unlink()
    if (root/'caowner.pub').read_bytes()==(root/'capeer.pub').read_bytes():raise PermissionError('shared native key')


@contextmanager
def setup_home():
    # This restricted launch gets public anchors and single-phase SSH keys,
    # but no application handoff, search broker, counters or account data.
    with tempfile.TemporaryDirectory(dir='/dev/shm') as home:
        yield dict(HOME=home,PW_SITE=home)


def exercise(stage,*,ticket=None,upstream=False):
    from database_probe import probe
    from disposable_vm import workplace_case_inputs
    from fresh import HERE,PLAN,RUN,channel,launch,matches_receipt
    from paired_board import verify_services
    from sibling_client import anchors
    from sibling_native import root_ca
    from task_case import verify
    from mas_case import verify as subjects
    stage('fixture')
    site=SITE;folder=Path(os.environ['CREDENTIALS_DIRECTORY'])
    plan=PLAN.read_bytes()
    if upstream and not ticket:raise PermissionError('integrated cycle requires issued access')
    mode=INTEGRATED_CYCLE if upstream else PRIVATE_CYCLE if ticket else PRIVATE_NATIVE
    order=native_order('integrated' if upstream else 'private')
    steps=INTEGRATED_HANDOFFS if upstream else HANDOFFS
    device=None
    creds=authority(folder,site,plan,mode)
    if probe('workplace',site/'volumes') is not None:raise RuntimeError('missing mixed database witness')
    src=site/'inputs'
    paths=[site/'volumes/caddy-data/caddy/pki/authorities/local/root.crt',
           *(src/(label+'-ca.pem') for label in ('seafile','finance-ingress','sogo','mail'))]
    trust=''.join(p.read_text('ascii').strip()+'\n' for p in paths)
    pins=anchors(trust)
    issuer=RUN/'issuer-roots.pem'
    issuer.write_text((src/'identity-ca.pem').read_text()+'\n'+pins[0])
    script=RUN/'native'
    script.write_text('exec /bin/bash "'+str(HERE/'guest.sh')+'" ca-workplace workplace-case\n')
    observed=[];original=None;owner=None;initial=None
    def publish(complete=False):
        # Keep this diagnostic separate from installed CA and the pair receipt.
        checks={'workplace.'+app+'.'+NATIVE[app]:'passed' if app in observed else 'blocked' for app in order}
        record=dict(mode=mode,planSha256=hashlib.sha256(plan).hexdigest(),complete=complete,
                    checks=checks,excluded=['lifecycle'] if upstream else ['workplace.searxng.real-search','lifecycle'])
        tmp=RUN/'native.pending'
        tmp.write_text(json.dumps(record,sort_keys=True)+'\n');tmp.replace(RUN/'native.json')
    publish()
    with tempfile.TemporaryDirectory(dir=RUN) as keys,channel(script,{**workplace_case_inputs(),**creds}) as session:
        if session.line(time.monotonic()+60)!=b'FULL-READY' or session.pending:raise RuntimeError('missing native fixture')
        verify_services({'PW_WEB_PORT':'443'},issuer)
        stage('sign')
        if not ticket:certificates(Path(keys))
        session.ack(b'start\n')
        uid=session.client_uid()
        # The application wire remains indexed from search (0), Planka (1).
        for app in steps:
            stage('handoff-'+app)
            if ticket:
                slot=Path(keys)/app;slot.mkdir(mode=0o700)
                check_time=ticket(slot,app)
            else:slot=Path(keys)
            if app==LANE_SETUP:handoff=setup_home()
            else:
                index=0 if app==SEARCH else HANDOFFS.index(app)+1
                handoff=session.handoff(index,sibling_suite(app),workplace=True)
            with handoff as env:
                home=Path(env['PW_SITE']);env['PW_JOURNEY_SITE']=session.origin_profile
                files=['known','caowner','caowner-cert.pub']
                if ticket:files.append('pins.json')
                if app in (LANE_SETUP,SEARCH,'planka','stalwart',HANDOFFS[-1]):files+=['capeer','capeer-cert.pub']
                for name in files:
                    with (home/name).open('xb') as out:out.write((slot/name).read_bytes())
                if app=='planka':
                    raw=(home/'owner-issuer').read_bytes()
                    if not raw.startswith(b'login=labowner\n'):raise PermissionError('unexpected board owner')
                    initial=hashlib.sha256(raw).digest();del raw
                if app==steps[0]:
                    (home/'anchors.pem').write_text(trust)
                else:
                    if not original:raise PermissionError('missing lane pair')
                    (home/'bindings.json').write_bytes(original)
                if app in ISSUER_RETURN:
                    login=home/'owner-issuer'
                    if not owner or hashlib.sha256(login.read_bytes()).digest()!=initial:raise PermissionError('changed setup owner')
                    login.unlink();(home/'owner-mailbox').unlink()
                    with login.open('xb') as out:out.write(owner)
                if app=='stalwart':
                    with (home/'mail-ca.pem').open('x') as out:out.write(pins[4])
                roots=() if app==LANE_SETUP else ('stalwart','sogo') if app=='stalwart' else (app,)
                for name in roots:
                    idx={'seafile':1,'firefly-iii':2,'sogo':3,'stalwart':4}.get(name,0)
                    if root_ca(home,name).strip()!=pins[idx].strip():raise PermissionError('changed trust')
                if app=='forgejo':
                    import forgejo_case
                    project=forgejo_case.prepare(home,'sso')
                if app==SEARCH:
                    from search_case import broker
                    from paired_search import admit_search,SETUP
                    stage('search-budget')
                    admit_search(home,check_time)
                    stage('search-broker')
                with (broker(home) if app==SEARCH else nullcontext()):
                    if app==SEARCH:stage('search-budget')
                    timeout=check_time() if ticket else 950
                    if app==SEARCH and timeout<SETUP:raise PermissionError('inadequate issued search time')
                    stage('launch-'+app)
                    result=launch([sys.executable,'-IB',HERE/'sibling_native.py',app,mode],env=env,timeout=timeout,
                                  stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
                    # Inspect failure before waiting for a broker whose client
                    # might have stopped before either one-shot exchange.
                    if result.returncode or not matches_receipt(home/'phase',b'complete',uid=uid):
                        for phase in ('owner','create','start','browser','before','write','after','checkpoint','stop','delete','clean'):
                            if matches_receipt(home/'phase',phase.encode(),uid=uid):
                                stage(phase+'-'+app)
                                break
                        if app==SEARCH and matches_receipt(home/'phase',b'budget',uid=uid):stage('search-budget-client')
                        raise RuntimeError('native handoff incomplete')
                    if app==SEARCH:stage('search-broker')
                stage('witness-'+app)
                if app==steps[0]:
                    original=handback(home/'bindings.json',uid);read_lanes(original)
                elif not matches_receipt(home/'bindings.json',original,uid=uid):raise PermissionError('changed lanes')
                if app=='planka':owner=owner_return(handback(home/'owner-return',uid))
                if app=='donetick':verify(home,uid)
                if app=='forgejo':forgejo_case.verify(project,native=True)
                if app=='matrix':
                    subjects()
                    if ticket:
                        from sibling_device import decode
                        device=handback(home/'original',uid,limit=20000)
                        if decode(device)['lane']!=read_lanes(original)['caowner']:raise PermissionError('changed device lane')
                if ticket:
                    check_time()
                    for key in slot.iterdir():key.unlink()
                    slot.rmdir()
            if app==LANE_SETUP:continue
            if app==SEARCH:
                from search_case import COUNTERS,close_link
                closed_counts=close_link()
            observed.append(app)
            if app=='stalwart':observed.append('sogo')
            publish()
        if upstream and COUNTERS.read_bytes()!=closed_counts:raise RuntimeError('unexpected later search traffic')
        if (observed!=order or session.line(time.monotonic()+30)!=b'FULL-WORKPLACE-END' or
                session.pending or PLAN.read_bytes()!=plan or authority(folder,site,plan,mode)!=creds):
            raise RuntimeError('incomplete private sequence')
        verify_services({'PW_WEB_PORT':'443'},issuer)
        session.ack(b'done\n')
    if ticket and not device:raise RuntimeError('missing original encrypted event')
    publish(True)
    stage('complete')
    return device

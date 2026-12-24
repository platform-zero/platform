"""Disposable sibling MFA. No signing key is mounted in an assurance client."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
import time
from uuid import UUID

HERE=Path(__file__).resolve().parent
WP=HERE.parents[1]/'workplace'
sys.path[:0]=[str(WP/'tests'),str(WP/'guest'),str(WP)]

NAMES=('caowner','capeer','excluded')
QUIET=dict(stdin=sp.DEVNULL,stderr=sp.DEVNULL,stdout=sp.DEVNULL)


def actors(rows):
    from accounts import validate
    from issuer import ISSUER
    validate(rows)
    if len(rows)!=len(NAMES): raise PermissionError('wrong actor count')
    for uid,(row,name) in enumerate(zip(rows,NAMES,strict=True),10000):
        if row!=dict(uid=uid,name=name,issuer=ISSUER,sub=str(UUID(row['sub'])),enabled=name!='excluded'):
            raise PermissionError('changed disposable subjects')
    return {row['name']:row for row in rows}


def discovery(cert):
    # Called in the isolated issuer namespace *before* admitting any browser.
    import ssl
    from issuer import ISSUER
    from oidc import oidc_json
    deadline=time.monotonic()+160
    while time.monotonic()<deadline:
        try:
            keys=oidc_json(ISSUER+'/protocol/openid-connect/certs',cert)
            if not keys.get('keys'): raise ValueError('no issuer keys')
            return keys
        except OSError as error:
            if isinstance(getattr(error,'reason',error),ssl.SSLError):raise
            time.sleep(1)
    raise TimeoutError


def issuer_image(share):
    archive=share/'images/keycloak.oci'
    index=share/'images.tsv'
    if (not share.is_absolute() or any(p.resolve(strict=True)!=p or not p.is_file() for p in (archive,index))):
        raise PermissionError('unexpected issuer input')
    rows=[line for line in index.read_text().splitlines() if line.partition('\t')[0]=='keycloak.oci']
    if len(rows)!=1 or not re.fullmatch(r'keycloak\.oci\t[0-9a-f]{64}',rows[0]):
        raise PermissionError('ambiguous or unselected issuer')
    image=rows[0].split('\t')[1]
    imported=sp.check_output(['podman','pull','--quiet','oci-archive:'+str(archive)],
                             timeout=180,stdin=sp.DEVNULL,stderr=sp.DEVNULL)
    if imported!=image.encode('ascii')+b'\n':
        raise PermissionError('wrong issuer archive')
    return image


@contextmanager
def server(root,pins,stage,*,private_cycle=False):
    from issuer import certificates, realm, ISSUER, CLIENT
    stage('issuer')
    image=issuer_image(Path('/usr/share/p0'))
    users={name:dict(user=name,password=secrets.token_urlsafe(24),secret=secrets.token_hex(16),after=0) for name in NAMES}
    realm_data=realm(users)
    for user in realm_data['users']:
        user['id']=pins[user['username']]['sub']
    certificates(root)
    inputs=root/'realm';inputs.mkdir(mode=0o700)
    (inputs/'workplace-realm.json').write_text(json.dumps(realm_data))
    for name in ('leaf.key','leaf.pem'):
        (root/name).rename(inputs/name)
    for p in (*inputs.iterdir(),inputs):os.chown(p,1000,0)
    container='p0-ca-issuer-'+secrets.token_hex(10)
    directory='/opt/keycloak/data/import'
    # The deployed archive defaults to PostgreSQL. This isolated realm must
    # never contact an installed database or inherit production persistence.
    cmd=['podman','run','--rm','--detach','--pull=never','--name='+container,'--log-driver=none','--http-proxy=false',
         '--network=ns:/run/netns/p0-ca','--user=1000:0','--cap-drop=all','--security-opt=no-new-privileges',
         '--env=KC_DB=dev-file','--env=JAVA_OPTS_APPEND=-Xmx768m -XX:ActiveProcessorCount=4','--timeout=9600' if private_cycle else '--timeout=850',
         f'--volume={inputs}:{directory}:ro,nosuid,nodev,noexec',image,'start-dev','--http-host=127.0.0.1',
         '--http-enabled=false','--https-port=18443','--hostname=https://localhost:18443','--import-realm',
         '--https-certificate-file='+directory+'/leaf.pem','--https-certificate-key-file='+directory+'/leaf.key']
    try:
        sp.run(cmd,timeout=45,check=True,**QUIET)
        stage('discovery')
        raw=sp.check_output(['ip','netns','exec','p0-ca',sys.executable,'-IB',__file__,'keys',root/'ca.pem'],
                            timeout=185,stderr=sp.DEVNULL)
        policy=dict(issuer=ISSUER,client=CLIENT,acr='2',jwks=json.loads(raw))
        yield users,policy
    finally:
        sp.run(['podman','rm','--force','--ignore',container],timeout=35,check=True,**QUIET)


def browser(home):
    # Runs as the confined client. The only handoff back is a single proof
    # via a private pipe. No token file, browser output or authentication retry.
    from issuer import ISSUER,CLIENT
    from oidc import login
    record=json.loads((home/'login.json').read_bytes())
    children=[]
    def begin(url):
        if children: raise PermissionError('login already attempted')
        proc=sp.Popen(['node',WP/'tests/issuer.cjs'],stdin=sp.PIPE,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        children.append(proc)
        proc.stdin.write(json.dumps(dict(url=url,**record['actor'])).encode());proc.stdin.close()
    try:
        proof=login(ISSUER,CLIENT,'2',record['nonce'],begin,cafile=home/'issuer-ca.pem',
                    cancelled=lambda:bool(children and children[0].poll() is not None))
    finally:
        for proc in children:
            try:status=proc.wait(timeout=10)
            except sp.TimeoutExpired:
                proc.kill();proc.wait();raise
            if status:raise SystemExit(status if status in (40,41,42,43) else 1)
    sys.stdout.write(proof)


def commission(home,stage):
    with issuer_session(stage) as issue:
        issue(home,'install')


@contextmanager
def issuer_session(stage,*,cycle=False):
    if os.getuid() or not Path('/run/netns/p0-ca').exists() or any(Path('/sys/class/net').glob('*/device')):
        raise PermissionError('disposable issuer session required')
    with tempfile.TemporaryDirectory(dir='/dev/shm') as private:
        root=Path(private)
        stage('enroll')
        sp.run(['tar','-C',private,'-xf','/dev/vdc','disposable-ca','pins.json'],timeout=10,check=True,**QUIET)
        pins=actors(json.loads((root/'pins.json').read_bytes()))
        ca=root/'disposable-ca'
        with server(root,pins,stage) as (users,policy):
            phases=['install','restart'] if cycle else ['install']
            def issue(home,phase):
                if not phases or phase!=phases[0]:raise PermissionError('unexpected issuer transition')
                phases.pop(0)
                try:return issue_members(home,root,pins,ca,users,policy,stage)
                except BaseException:
                    phases.clear()
                    raise
            try:
                yield issue
                if phases:raise RuntimeError('missing issuer admission')
            finally:
                phases.clear()


def issue_members(home,root,pins,ca,users,policy,stage):
    from disposable_vm import install_site_trust
    from fresh import launch
    from admission import authenticate, nonce, sign, NotMember
    deadlines=[]
    for name in reversed(NAMES):
        key='ssh-ed25519 '+sp.check_output(['ssh-keygen','-y','-f',home/name],
            text=True,stderr=sp.DEVNULL,timeout=5).split()[1]
        challenge=secrets.token_hex(32)
        with tempfile.TemporaryDirectory(dir='/dev/shm') as case:
            stage('browser')
            client=Path(case)
            shutil.copyfile(root/'ca.pem',client/'issuer-ca.pem')
            install_site_trust(client,('issuer',))
            (client/'login.json').write_text(json.dumps(dict(actor=users[name],nonce=nonce(key,challenge))))
            result=launch([sys.executable,'-IB',HERE/'lane_admission.py','browser'],env=dict(HOME=case,PW_SITE=case),
                          timeout=190,stdin=sp.DEVNULL,stderr=sp.DEVNULL,stdout=sp.PIPE)
            if result.returncode:
                stage({41:'password',42:'otp',43:'callback'}.get(result.returncode,'browser'))
                raise PermissionError('MFA not completed')
        # Reauthentication on the same issuer uses a later OTP window even
        # if the next boot was fast. Never retry the original submission.
        users[name]['after']=int(time.time())//30
        stage('membership' if name=='excluded' else 'subject')
        try:
            issuer,subject,until=authenticate(policy,result.stdout.decode('ascii'),key,challenge,
                                              expected_subject=pins[name]['sub'])
        except NotMember:
            if name!='excluded':raise
            continue
        if name=='excluded' or (issuer,subject)!=(pins[name]['issuer'],pins[name]['sub']):
            raise PermissionError('unexpected membership or subject')
        stage('sign')
        with (home/(name+'-cert.pub')).open('x') as cert:
            cert.write(sign(ca,pins[name],key,until))
        deadlines.append(until)
    if len(deadlines)!=2:raise PermissionError('incomplete issuer decision')
    return min(deadlines)


def cycle(stage,ready,*,ticket=None):
    from fresh import launch,Local,matches_receipt
    from lane_peer import LANE
    from sibling_device import wait_transition
    from sibling_group import handback
    uid=Local.client_uid(None)
    from contextlib import nullcontext
    if not ticket:
        consent=sp.check_output(['tar','-xOf','/dev/vdc','cycle-once'],timeout=10,stderr=sp.DEVNULL)
        if consent!=b'workplace.issuer-cycle:two-boots-once\n':raise PermissionError('missing cycle authority')
    original=None
    with (nullcontext() if ticket else issuer_session(stage,cycle=True)) as issue:
        for phase,operation in (('install','cycle'),('restart','cycle-return')):
            with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
                home=Path(tmp)
                stage('handoff')
                if ticket:
                    check_time=ticket(home,operation)
                    until=time.time()+check_time()
                else:
                    sp.run(['tar','-C',tmp,'-xf','/dev/vdc','known','excluded','excluded-cert.pub'],timeout=10,check=True,**QUIET)
                    # Neither member's private key nor its MFA certificate survives
                    # the cut. Only the nonmember rejection fixture is reused.
                    for name in NAMES[:2]:
                        sp.run(['ssh-keygen','-q','-t','ed25519','-N','','-C','cycle','-f',home/name],
                               timeout=5,check=True,**QUIET)
                    until=issue(home,phase)
                if original:
                    with (home/'lane.id').open('xb') as out:out.write(original)
                stage('launch')
                started=time.time();begin=time.monotonic();seconds=int(until-started)-2
                if not 60<=seconds<=300:raise PermissionError('inadequate certificate slot')
                result=launch([sys.executable,'-IB',HERE/'lane_peer.py',operation],env=dict(HOME=tmp,PW_SITE=tmp),
                              timeout=seconds,**QUIET)
                stage('receipt')
                if (result.returncode or not started<=time.time()<until or time.monotonic()-begin>=seconds or
                        not matches_receipt(home/'phase',b'complete',uid=uid)):
                    allowed='owner peer excluded mismatch shell create start running isolation other desktop reopen replace developer stop delete clean withdraw disconnect revoked unaffected parked limits separation issue models renew clear cleared'
                    for name in allowed.split():
                        if matches_receipt(home/'phase',name.encode(),uid=uid):stage(name)
                    raise RuntimeError('missing timely cycle witness')
                if ticket:check_time()
                value=handback(home/'lane.id',uid,limit=36)
                if not re.fullmatch(LANE,value) or (original and original!=value):raise PermissionError('changed lane')
                original=value
            if phase=='install':
                stage('disconnect')
                print('P0-CYCLE parked',flush=True)
                wait_transition(ready,time.monotonic()+300)
    stage('complete')


if __name__=='__main__':
    if (sys.argv[1:]==['browser'] and os.getuid() and os.environ.get('PW_CA_FRESH')=='1'
            and Path('/run/.containerenv').is_file() and not sys.stdout.isatty()):
        browser(Path(os.environ['PW_SITE']))
    elif len(sys.argv)==3 and sys.argv[1]=='keys' and not os.getuid():
        print(json.dumps(discovery(Path(sys.argv[2]))))
    else:raise SystemExit(2)

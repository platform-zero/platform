"""Disposable real Keycloak password+OTP issuer for the isolated SSH diagnostic."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent/'guest')]
from oidc import login, oidc_json
from admission import nonce, authenticate

ISSUER = 'https://localhost:18443/realms/workplace'
CLIENT = 'p0-ssh'


def realm(users):
    def step(provider, priority, **extra):
        return dict(authenticator=provider, priority=priority, requirement='REQUIRED', authenticatorFlow=False, **extra)
    def mapper(name, provider, **config):
        return dict(name=name, protocol='openid-connect', protocolMapper=provider,
                    config={'id.token.claim':'true','access.token.claim':'false',**config})
    def flow(name, top, steps):
        return dict(alias=name, providerId='basic-flow', topLevel=top, builtIn=False,authenticationExecutions=steps)
    subjects = []
    for username, data in users.items():
        credentials = [dict(type='password', value=data['password'],temporary=False),
                       dict(type='otp', secretData=json.dumps({'value':data['secret']}),
                            credentialData=json.dumps(dict(subType='totp',digits=6,counter=0,period=30,algorithm='HmacSHA1')))]
        subjects.append(dict(username=username, enabled=True, firstName='Disposable', lastName='Participant',
                             email=username+'@example.invalid',emailVerified=True,credentials=credentials,
                             groups=['/workspace-users'] if username!='excluded' else []))
    return dict(realm='workplace', enabled=True, sslRequired='all',groups=[dict(name='workspace-users')],
                users=subjects, browserFlow='workplace',
                authenticatorConfig=[dict(alias='step-two',config={'loa-condition-level':'2','loa-max-age':'0'})],
                authenticationFlows=[flow('workplace',True,[step('auth-username-password-form',10),
                                    dict(flowAlias='second',authenticatorFlow=True,requirement='CONDITIONAL',priority=20)]),
                                    flow('second',False,[step('conditional-level-of-authentication',10,authenticatorConfig='step-two'),
                                                         step('auth-otp-form',20)])],
                clients=[dict(clientId=CLIENT, enabled=True, publicClient=True, standardFlowEnabled=True,
                    protocol='openid-connect', directAccessGrantsEnabled=False,serviceAccountsEnabled=False,
                    redirectUris=['http://127.0.0.1:17842/workplace/callback'],
                    attributes={'pkce.code.challenge.method':'S256'},
                    protocolMappers=[mapper('membership','oidc-group-membership-mapper',**{'full.path':'true','claim.name':'groups'}),
                                     mapper('assurance','oidc-acr-mapper')])])


def certificates(home):
    """Mint a local-only fixture chain. The client receives ca.pem only."""
    def cmd(*argv):
        sp.run(argv,cwd=home,stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=20,check=True)
    cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem',
        '-days','1','-subj','/CN=Disposable Workplace Test CA','-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign,cRLSign')
    cmd('openssl','req','-newkey','rsa:2048','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=localhost')
    (home/'ext').write_text('subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n')
    cmd('openssl','x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial',
        '-out','leaf.pem','-days','1','-extfile','ext')
    (home/'ca.key').unlink()


@contextlib.contextmanager
def fixture(runtime, *, actors=False,local_link=False):
    if local_link:
        from search_isolation import isolated
        private=actors and isolated(True)
    else:
        private=[name for _,name in socket.if_nameindex()]==['lo']
    if not private or os.geteuid()==0:
        raise RuntimeError('require disposable isolated namespace')
    with tempfile.TemporaryDirectory(dir='/dev/shm',prefix='wp-login-') as tmp:
        home = Path(tmp)
        kc = home/'keycloak'
        shutil.copytree(runtime,kc)
        users = {u: dict(user=u,password=secrets.token_urlsafe(24),secret=secrets.token_hex(16),after=0)
                 for u in ('alice','bob','excluded')}
        imports = kc/'data/import'
        imports.mkdir(parents=True)
        config=realm(users)
        registrations={}
        if actors:
            # Pre-commission two disposable registrations, no human grants, no admin token.
            for lane in ('research','parked'):
                client='lane-'+secrets.token_hex(12)
                registrations[lane]=(client,secrets.token_urlsafe(32))
                config['clients'].append(dict(clientId=client,enabled=True,protocol='openid-connect',
                    standardFlowEnabled=False,directAccessGrantsEnabled=False,serviceAccountsEnabled=True,
                    fullScopeAllowed=False,publicClient=False,secret=registrations[lane][1],
                    protocolMappers=[dict(name='audience',protocol='openid-connect',protocolMapper='oidc-audience-mapper',
                        config={'access.token.claim':'true','id.token.claim':'false','included.custom.audience':'workplace-identity'})]))
                config['users'].append(dict(username='service-account-'+client,serviceAccountClientId=client,
                                            enabled=True,groups=[]))
        (imports/'workplace-realm.json').write_text(json.dumps(config))
        def cmd(*argv):
            sp.run(argv,cwd=tmp,stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=20,check=True)
        certificates(home)
        db = home/'.pki/nssdb'; db.mkdir(parents=True)
        cmd('certutil','-N','-d','sql:'+str(db),'--empty-password')
        cmd('certutil','-A','-n','test','-d','sql:'+str(db),'-t','C,,','-i','ca.pem')
        env=dict(HOME=tmp,PATH='/usr/lib/jvm/java-21-openjdk-amd64/bin:/usr/local/bin:/usr/bin:/bin',LANG='C.UTF-8',
                 JAVA_HOME='/usr/lib/jvm/java-21-openjdk-amd64',JAVA_OPTS_APPEND='-Xmx768m -XX:ActiveProcessorCount=4')
        cert = home/'ca.pem'
        with (home/'server.log').open('wb') as log:
            proc = sp.Popen(['bash',kc/'bin/kc.sh','start-dev','--http-host=127.0.0.1','--http-enabled=false',
                             '--https-port=18443','--hostname=https://localhost:18443','--import-realm',
                             '--https-certificate-file='+str(home/'leaf.pem'),'--https-certificate-key-file='+str(home/'leaf.key')],
                            cwd=tmp,env=env,stdin=sp.DEVNULL,stdout=log,stderr=sp.STDOUT)
            try:
                deadline=time.monotonic()+120
                while proc.poll() is None and time.monotonic() < deadline:
                    try:
                        jwks=oidc_json(ISSUER+'/protocol/openid-connect/certs', cert)
                        break
                    except OSError as error:
                        if 'CERTIFICATE_VERIFY_FAILED' in str(error):
                            raise RuntimeError('private CA rejected') from error
                        time.sleep(.5)
                else:
                    lines=(home/'server.log').read_text(errors='replace').splitlines()
                    markers=[key for key in ('Permission denied','Unknown option','ERROR','Unrecognized field','Import failed',
                             'not found','Exception','Caused by','No such file','not executable') if any(key in l for l in lines)]
                    raise RuntimeError('test issuer startup failed: '+str(markers))
                policy=dict(issuer=ISSUER,client=CLIENT,acr='2',jwks=jwks)
                def prove(name, bound_nonce):
                    browsers=[]
                    def browser(url):
                        child=sp.Popen(['node',HERE/'issuer.cjs'],env=env,stdin=sp.PIPE,stdout=sp.DEVNULL)
                        browsers.append(child)
                        child.stdin.write(json.dumps(dict(url=url,**users[name])).encode()); child.stdin.close()
                    try:
                        proof=login(ISSUER,CLIENT,'2',bound_nonce,browser,cafile=cert,
                                    cancelled=lambda: bool(browsers and browsers[-1].poll() is not None))
                    finally:
                        for child in browsers:
                            try:
                                code=child.wait(10)
                            except sp.TimeoutExpired:
                                child.kill(); child.wait(); raise
                            if code:
                                error=RuntimeError('private sign-in failed')
                                error.issuer_phase={40:'browser',41:'password',42:'otp',43:'callback'}.get(code)
                                raise error from None
                    users[name]['after']=int(time.time())//30
                    return proof
                if actors:
                    from actor import identify
                    def service(lane):
                        client,secret=registrations[lane]
                        result=oidc_json(ISSUER+'/protocol/openid-connect/token',cert,
                                         dict(grant_type='client_credentials',client_id=client,client_secret=secret))
                        proof=result['access_token']
                        return identify(policy,client,proof),dict(client=client,proof=proof)
                    yield policy,prove,service
                else:
                    yield policy, prove
            finally:
                proc.terminate()
                try: proc.wait(25)
                except sp.TimeoutExpired:
                    proc.kill(); proc.wait()


if __name__ == '__main__':
    os.umask(0o077)
    with fixture(Path(sys.argv[1]).resolve()) as (policy, prove):
        challenge=secrets.token_hex(32)
        key='ssh-ed25519 ' + sp.check_output(['ssh-keygen','-y','-f',sys.argv[2]],text=True).split()[1]
        token=prove('alice',nonce(key,challenge))
        authenticate(policy, token, key, challenge)
        print('Real Keycloak: password and OTP, PKCE, issuer, audience, assurance, key binding and membership accepted')

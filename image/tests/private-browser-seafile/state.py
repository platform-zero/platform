"""Native site materialization, source commitments, read-only recovery checks."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import stat
from admission import BUNDLE, REPO, need, digest, sha
from engine import run, SITE, TOOLS, PREFIX

ROLES=('owner','reader','outsider')
LOGINS=('labowner','filesreader','filesoutsider')
GROUPS={'owner':['operators','users'],'reader':['files-web'],'outsider':['files-web']}


def born(path,data):
    with path.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_DIRECTORY);os.fsync(fd);os.close(fd)


def prepare(b,work):
    # /var/lib and /usr/libexec are PRIVATE tmpfs overlays made by the launcher.
    TOOLS.mkdir(); release=Path('/run/sf-release');release.mkdir(mode=0o755);release.chmod(0o755)
    for name in ('site-commission','site-render','site-vapid','site-pki','owner-access','initializer'):
        shutil.copyfile(REPO/'image/guest'/(name+'.sh'),TOOLS/name);(TOOLS/name).chmod(0o700)
    shutil.copy2(REPO/'image/guest/retired-bootstrap',TOOLS/'retired-bootstrap')
    run('cc','-O2','-o',TOOLS/'site-password',REPO/'image/guest/site-password.c','-lcrypt','-lcrypto')
    for p in (b/'release-inputs').iterdir():
        f=release/p.name;shutil.copyfile(p,f);f.chmod(0o444)
    source=work/'original';source.mkdir();SITE.mkdir();run('mount','--bind',source,SITE);(SITE/'inputs').mkdir()
    notice=Path('/run/sf-notice');born(notice,b'Disposable local Seafile component only.\n');policy=Path('/run/sf-policy')
    run('/usr/bin/python3','-IB',REPO/'image/commission-policy.py','--owner-login',LOGINS[0],'--owner-email',LOGINS[0]+'@p0.invalid',
        '--accept-qbittorrent-notice','--private-owner-mail','--seafile-roster',*LOGINS[1:],'--planka-notice',notice,policy)
    run(TOOLS/'site-commission','enroll',SITE,b/'site-policy.list',input=policy.read_bytes());policy.unlink()
    run('bash','-ec','die(){ exit 1; }; source "$1"; test "$(site_identity_status "$2")" = no; site_identity_commit "$2" no',
        'site',REPO/'image/guest/site-identity.sh',SITE)
    for name in ('site-pki','site-render'):run(TOOLS/name,SITE,b,'no',seconds=900)
    (SITE/'volumes').mkdir();(SITE/'initializers').mkdir();shutil.copy2(b/'initializers.tsv',SITE/'initializers/plan.tsv')
    # Create mountpoints from the compiled UID/GID table; only selected units run.
    for l in (b/'volumes.tsv').read_text().splitlines():
        n,u,g=l.split('\t');d=SITE/'volumes'/n;d.mkdir();os.chown(d,int(u),int(g))


def original():
    inputs=SITE/'inputs';realm=json.loads((inputs/'identity-realm.json').read_bytes());users=realm['users'];native_doc=json.loads((inputs/'seafile-users.json').read_bytes())
    need(len(users)==3 and native_doc['schema']=='p0-seafile-roster-v1' and realm['verifyEmail'] is True,'v4-realm')
    c,native,actors={}, {}, {}; scratch=Path('/run/sf-handoffs');scratch.mkdir()
    def handoff(service,login):
        f=scratch/service;run(TOOLS/'owner-access',service,f);s=f.read_text();f.unlink();m=re.fullmatch('login='+re.escape(login)+'\ninitial-password=([0-9a-f]{64})\n',s)
        need(m,'original-handoff');return m[1]
    for role,login in zip(ROLES,LOGINS):
        email=login+('@p0.invalid' if role=='owner' else '@p0.home.arpa');u,=[r for r in users if r['username']==login];o=role=='owner'
        need(u['email']==email and u['enabled'] and not u['emailVerified'] and set(u['requiredActions'])=={'UPDATE_PASSWORD','CONFIGURE_TOTP'} and
             sorted(u['groups'])==['/'+g for g in GROUPS[role]] and (o or not u.get('clientRoles')),'v4-imported-actor')
        temp=handoff('keycloak' if o else 'seafile-'+role+'-issuer',login)
        password=handoff('seafile' if o else 'seafile-'+role+'-native',email)
        box=handoff('mail' if o else 'seafile-'+role+'-mailbox',login+'@p0.home.arpa')
        need(u['credentials']==[{'type':'password','temporary':True,'value':temp}] and native_doc[role]=={'email':email,'password':password},'original-credential')
        actors[role]={'subject':u['id'],'login':login,'email':email};native[role]=password
        c[role]={'temporary':temp,'replacement':secrets.token_hex(32),'mailPassword':box}
    mailbox=json.loads((inputs/'mail-users.json').read_bytes());need(all(c[r]['mailPassword']==mailbox[k] for r,k in zip(ROLES,('mailbox','filereader','fileoutsider'))) and
        len(set(native.values())|{v for cred in c.values() for v in cred.values()}|{mailbox['sender']})==13,'custody-separation')
    p={'site':(SITE/'site-id').read_text().strip(),'actors':actors,'groups':GROUPS,'policySha256':digest(SITE/'commission.policy'),'bundleSha256':BUNDLE,
       'nativeCredentialSha256':{r:sha(v.encode()) for r,v in native.items()}}
    return p,c,native


def pki():
    i=SITE/'inputs';caddy=SITE/'volumes/caddy-data/caddy';edge='keycloak-auth.p0.home.arpa'; hosts={}
    roots={k:p.read_text() for k,p in [('identity',i/'identity-ca.pem'),('seafile',i/'seafile-ca.pem'),
          ('caddy',caddy/'pki/authorities/local/root.crt'),('mail',i/'mail-ca.pem')]}
    for host,k,leaf in [('auth.p0.home.arpa','identity',i/'identity-web.pem'),('files.p0.home.arpa','seafile',i/'seafile-web.pem'),
                        (edge,'caddy',caddy/'certificates/local'/edge/(edge+'.crt')),('mail','mail',SITE/'pki/mail/cert.pem')]:
        # Caddy storage may contain a chain. Commit to exactly its first certificate.
        pem=leaf.read_text().split('-----END CERTIFICATE-----',1)[0]+'-----END CERTIFICATE-----\n'
        hosts[host]={'authority':k,'caSha256':sha(roots[k].encode()),'leafDerSha256':sha(ssl.PEM_cert_to_DER_cert(pem))}
    mail=hosts.pop('mail');mail.pop('authority');return hosts,mail,roots


def keycloak_witness(engine,p):
    # Local postgres socket inside *this* native service. No authn as a human,
    # reset, email send, DB export or credential material returned. Recompute the
    # digest of immutable credential rows; counts alone don't bind prior state.
    sql=b'''BEGIN TRANSACTION READ ONLY;
SET LOCAL statement_timeout='5s';
SELECT json_build_array(u.id,u.username,u.email,u.enabled,u.email_verified,
  (SELECT count(*) FROM user_required_action a WHERE a.user_id=u.id),
  (SELECT json_agg(json_build_array(c.type,encode(sha256(convert_to(json_build_array(c.id,c.created_date,c.credential_data,c.secret_data)::text,'UTF8')),'hex')) ORDER BY c.type,c.id)
    FROM credential c WHERE c.user_id=u.id))
FROM user_entity u JOIN realm r ON r.id=u.realm_id WHERE r.name='p0v3' AND u.service_account_client_link IS NULL ORDER BY u.id;
ROLLBACK;'''
    raw=engine.pod('exec','-i',PREFIX+'postgres','psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','keycloak',input=sql,out=True)
    return verified_credentials(raw,p)


def verified_credentials(raw,p):
    need(len(raw)<4096,'native-issuer-read');rows=list(map(json.loads,raw.splitlines()));need(len(rows)==3,'native-roster')
    want={(a['subject'],a['login'],a['email']) for a in p['actors'].values()}
    for sub,login,email,enabled,verified,actions,creds in rows:
        need((sub,login,email) in want and enabled is True and verified is True and actions==0 and
             [c[0] for c in creds]==['otp','password'] and all(re.fullmatch('[a-f0-9]{64}',c[1]) for c in creds),'native-credential-state');want.remove((sub,login,email))
    need(not want,'original-subjects');return sha(raw)


def tree(path):
    # Offline, stopped volumes only. Streaming commitment includes names, modes,
    # ownership, link targets and bytes, not mutable timestamps. Never follow links.
    h=hashlib.sha256()
    for p in sorted(path.rglob('*')):
        s=p.lstat();v=s.st_mode
        if stat.S_ISREG(v):value=digest(p)
        elif stat.S_ISDIR(v):value='dir'
        elif stat.S_ISLNK(v):value=os.readlink(p)
        elif stat.S_ISSOCK(v) and 'seafile-rpc' in p.parts:value='socket'
        else:raise ValueError('unexpected-site-inode')
        h.update(json.dumps([p.relative_to(path).as_posix(),v,s.st_uid,s.st_gid,value],ensure_ascii=True).encode()+b'\n')
    return h.hexdigest()

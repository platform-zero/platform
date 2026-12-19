#!/usr/bin/python3
"""Offline admission control for the proposed complete operator template profile.

Partial component projections do not create the required manifest and cannot
pass this boundary. This tool does not change policy, boot, or publish.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

def require(condition,message):
    if not condition: raise ValueError(message)


PROFILE='operator-only-sso-v1'
NAMES=re.compile(r'[a-z][a-z0-9.-]{0,79}')
OPERATOR_FIELDS={'owner-login','owner-email','planka-terms','qbt-legal'}
HEX=re.compile(r'[a-f0-9]{64}')
POLICY_SLOT=re.compile(rb'\{\{p0:policy:([a-z][a-z0-9-]{0,63})\}\}')


# Independently reconstructed from the reviewed 143-file domain base and
# 24 substitutions. Cover unchanged members too (including transport, DB
# authentication and service settings). This is not an image release lock.
REVIEWED_PROJECTION = 'a1f4954e11c46f0eb3aea262565c57278c4ddfce8c7d0ceecd61abf2470ce20f'


def bytes_at(path,limit=1048576):
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as stream:
        info=os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink==1, 'non-regular or linked profile member')
        data=stream.read(limit+1)
    require(len(data)<=limit,'oversized profile member')
    return data


def read_object(pairs):
    obj={}
    for name,value in pairs:
        require(name not in obj,'duplicate profile key')
        obj[name]=value
    return obj


def check_bundle(bundle):
    profile = check_projection(bundle)
    # Compare against the pinned original issuer on the build host. The
    # installed checker pins every projected byte independently, below.
    realm = json.loads(bytes_at(profile/'identity-realm.json'), object_pairs_hook=read_object)
    owner, = realm['users']
    original=bundle/'site-full-sso-templates'
    require(original.is_dir() and not original.is_symlink(), 'missing full issuer')
    raw=bytes_at(original/'identity-realm.json')
    require(hashlib.sha256(raw).hexdigest()=='b8349424d8274b5dcd1f6937911799e2d88a7bca7a7ea20ef4f99b8a93407b46',
            'wrong full issuer contract')
    full=json.loads(raw,object_pairs_hook=read_object)
    original_owner, = [u for u in full['users'] if u['id']==owner['id']]
    require(original_owner['groups']==['/operators','/users'] and
            owner==dict(original_owner, groups=['/operators','/users','/developers','/grafana-editors']),
            'owner permissions or enrollment changed')
    require({k:v for k,v in full.items() if k!='users'}=={k:v for k,v in realm.items() if k!='users'},
            'operator projection changed issuer clients or realm policies')
    return profile


def check_projection(bundle):
    profile=bundle/'site-operator-sso-templates'
    require(profile.is_dir() and not profile.is_symlink(),'complete operator template profile missing')
    policy=bytes_at(bundle/'site-operator-policy.list',4096).decode('ascii').splitlines()
    require(set(policy)==OPERATOR_FIELDS and len(policy)==len(OPERATOR_FIELDS),'unexpected operator enrollment fields')
    document=bytes_at(bundle/'site-operator-sso.json',65536)
    manifest=json.loads(document,object_pairs_hook=read_object)
    require(set(manifest)=={'schema','profile','templates'} and type(manifest['schema']) is int
            and manifest['schema']==5 and manifest['profile']==PROFILE,'not a complete operator projection')
    hashes=manifest['templates']
    require(isinstance(hashes,dict) and bool(hashes) and all(NAMES.fullmatch(n) and isinstance(h,str) and HEX.fullmatch(h)
            for n,h in hashes.items()),'invalid operator template manifest')
    inventory=bytes_at(bundle/'site-render.tsv')
    require(hashlib.sha256(inventory).hexdigest()=='94c147b7643dd7f39d929b4475f442e66c585b71b26c15aff50144c72b1a922e',
            'wrong render inventory, ownership or modes')
    # inputs.tsv specifies actual consumers, not just filesystem permissions.
    # The media initializer and server must both read the immutable marker.
    bindings=bytes_at(bundle/'inputs.tsv')
    require(hashlib.sha256(bindings).hexdigest()=='d01b4d29b6bae532a46ce327599ce9d101fc5021b1d63c5266633c5d4845ef89',
            'wrong operator application recipients')
    names=[row.split('\t',1)[0] for row in inventory.decode('ascii').splitlines()]
    require(len(names)==len(set(names)) and set(names)==set(hashes)=={p.name for p in profile.iterdir()},
            'operator profile must cover the complete render inventory without fallback')
    by_name={}
    for name,expected in hashes.items():
        data=bytes_at(profile/name)
        require(hashlib.sha256(data).hexdigest()==expected,'operator template digest mismatch')
        require({field.decode('ascii') for field in POLICY_SLOT.findall(data)}<=OPERATOR_FIELDS,'operator template references a test actor')
        by_name[name]=data
    realm=json.loads(by_name['identity-realm.json'],object_pairs_hook=read_object)
    owner,=realm['users']
    require(owner['id']=='{{p0:uuid:site-owner-sub}}' and owner['username']=='{{p0:policy:owner-login}}'
            and owner['email']=='{{p0:policy:owner-email}}' and owner['emailVerified'] is False
            and owner['enabled'] is True and owner['requiredActions']==['UPDATE_PASSWORD','CONFIGURE_TOTP'],
            'operator realm must contain only the original unverified site-owner slot')
    require(realm['realm']=='p0v3' and realm['sslRequired']=='all' and len(realm['clients'])==19,
            'wrong compiled issuer contract')
    require(owner['groups']==['/operators','/users','/developers','/grafana-editors'], 'wrong owner grants')
    require([line for line in by_name['mail-bootstrap.env'].splitlines() if line.startswith(b'P0_MAIL_PROFILE=')]
            ==[b'P0_MAIL_PROFILE=operator-private-drafts-v1'], 'mail initializer requires the explicit operator profile')
    mail=json.loads(by_name['mail-users.json'],object_pairs_hook=read_object)
    require(mail==dict(mailbox='{{p0:hex:owner-mail-reader}}',sender='{{p0:hex:keycloak-mail-submit}}',
                       groupoperator='{{p0:hex:sogo-site-operator}}'),
            'operator mail must isolate the verifier and sender from the draft account')
    mail_seed=json.loads(by_name['mail-seed.json'],object_pairs_hook=read_object)
    accounts,=[row['arguments']['create'] for row in mail_seed if row['method']=='x:Account/set']
    names={'mailbox':owner['username'],'sender':'p0verify','groupoperator':'groupoperator'}
    rights={'mailbox':'authenticate emailReceive imapAuthenticate imapCapability imapExamine imapSearch imapFetch',
            'sender':'authenticate emailSend',
            'groupoperator':('authenticate imapAuthenticate imapCapability imapId imapList imapLsub imapNamespace '
                             'imapSelect imapExamine imapStatus imapSearch imapSort imapFetch imapCreate imapAppend '
                             'imapStore imapSubscribe imapThread imapEnable imapMyRights')}
    require(set(accounts)==set(mail),'unexpected mail account')
    for key,account in accounts.items():
        require(account['name']==names[key] and account['roles']=={'@type':'User'} and
                account['permissions']=={'@type':'Replace','enabledPermissions':dict.fromkeys(rights[key].split(),True)} and
                account['credentials']=={'0':{'@type':'Password','secret':'@password:'+key}}, 'mail account can escape its scope')
    sogo=by_name['sogo-session.env'].splitlines()
    require(sogo==[b'P0_SOGO_CLIENT={{p0:hex:oidc-sogo-web}}',b'P0_SOGO_PROFILE=operator-private-drafts-v1',
                  b'P0_SOGO_OWNER_SUB={{p0:uuid:site-owner-sub}}',b'P0_SOGO_OWNER_PASS={{p0:hex:sogo-site-operator}}'],
            'groupware session is not bound only to the operator draft account')
    hub=json.loads(by_name['jupyterhub-hub-settings.json'],object_pairs_hook=read_object)
    require(hub['hubOidc']==dict(profile='operator-one-notebook-v1',secret='{{p0:hex:oidc-notebooks-hub}}',
                                 subjects={'p0-notebook-owner':owner['id']})
            and not hub['passwords'] and set(hub['servers'])=={'p0-notebook-owner'}, 'wrong operator notebook allocation')
    erp=by_name['erp-site-bootstrap.env'].splitlines()
    require(erp.count(b'ERP_OWNER_SUB={{p0:uuid:site-owner-sub}}')==1
            and erp.count(b'ERP_SITE_PROFILE=operator-pending-setup-v1')==1
            and not any(line.startswith((b'ERP_VISITOR_',b'ERP_DESK_FIXTURE=',b'ERP_CUSTOMER_WRITER_SUB=')) for line in erp),
            'operator ERP projection requires supervised setup, not a test company')
    social=json.loads(by_name['mastodon-oidc-subjects.json'],object_pairs_hook=read_object)
    require(social==dict(profile='operator-only-v1',owner=owner['id']), 'wrong operator Mastodon roster')
    board=json.loads(by_name['planka-oidc-subjects.json'],object_pairs_hook=read_object)
    require(board==dict(profile='operator-only-v1',owner=dict(email=owner['email'],subject=owner['id']),people=[])
            and by_name['planka-runtime.env'].splitlines().count(b'P0_BOARD_SITE_MODE=operator-only-v1')==1,
            'Planka requires a single bound operator and supervised notice acceptance')
    files=json.loads(by_name['seafile-users.json'],object_pairs_hook=read_object)
    seahub=json.loads(by_name['seafile-oidc.json'],object_pairs_hook=read_object)
    require(files==dict(schema='p0-seafile-operator-only-v1',owner=dict(email=owner['email'],password='{{p0:hex:seafile-owner-password}}'))
            and seahub==dict(profile='operator-only-v1',secret='{{p0:hex:oidc-seafile-web}}',subjects={owner['id']:owner['email']}),
            'Seafile lacks its original native owner and exact issued subject binding')
    for asset in ('jellyfin-oidc-subjects.json','homeassistant-oidc-subjects.json'):
        require(json.loads(by_name[asset],object_pairs_hook=read_object)=={'owner':owner['id']},'per-app owner binding differs')
    require(json.loads(by_name['wikijs-members.json'],object_pairs_hook=read_object)=={'p0-operator':owner['id']},
            'Wiki profile still has disposable contributors')
    require(by_name['jellyfin-full-case-profile']==b'media-owner-v1.0\n','wrong media profile')
    for asset in ('donetick-circle-lead-signup.json','donetick-outsider-signup.json','donetick-app-nonmember-signup.json'):
        require(by_name[asset]==b'[]\n','unexpected DoneTick test signup')
    require(by_name['donetick-actor-enroll.env'].splitlines().count(b'P0_CHORE_ROSTER=owner-only-v1')==1,
            'wrong DoneTick initialization profile')
    require(hashlib.sha256(document).hexdigest()==REVIEWED_PROJECTION, 'unreviewed operator application binding')
    return profile


if __name__=='__main__':
    try:
        if len(sys.argv)==3 and sys.argv[1]=='--installed':
            bundle = Path(sys.argv[2])
            require(bytes_at(bundle/'site-policy.list') == b'operator-only-sso-v1\n', 'not an operator image')
            profile = check_projection(bundle)
            for target in bundle.glob('site-*templates'):
                if target != profile:
                    require(target.is_dir() and not target.is_symlink() and not any(target.iterdir()),
                            'unexpected alternate templates in operator root')
        elif len(sys.argv)==2:
            check_bundle(Path(sys.argv[1]))
        else:
            raise ValueError('expected compiled bundle or installed operator payload')
    except (OSError,KeyError,TypeError,ValueError,RuntimeError):
        raise SystemExit('Operator commissioning release contract refused (no boot or publication).') from None
    print('Operator template structure verified. Native boot, recovery, and live access are not asserted.')

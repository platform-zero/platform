"""Disjoint web/phone playback pins. Only the web cast has a recurring grant."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sqlite3
from contextlib import closing
import subprocess as sp
import time
from uuid import UUID

import ca_custody as c
import cache_read
import gateway_grants as issuer
from journey_registry import unique

KEY='jellyfin.play-resume'
ROLES={'reader':'viewer','outsider':'visitor','nonmember':'excluded'}
PHONE='jellyfin.phone-play'


def household(key):
    if key not in (KEY,PHONE):raise PermissionError('unknown media roster')
    lane='phone' if key==PHONE else 'web'
    return lane,{role:'media'+lane+suffix for role,suffix in ROLES.items()}


CAST=household(KEY)[1]


def people(users,subjects,links,*,key=KEY):
    lane,cast=household(key)
    expected={'owner',*(f'{cast}-{role}' for cast in ('web','phone') for role in ('viewer','visitor'))}
    if (subjects.keys()!=expected or set(subjects.values())!=links.keys() or
            len({UUID(native) for native in links.values()})!=len(expected)):
        raise PermissionError('changed media assignments')
    out={}
    for role,name in cast.items():
        sub,=[u['id'] for u in users if u['username']==name and u['groups']==[] and u['enabled'] is True]
        suffix=ROLES[role]
        if str(UUID(sub))!=sub:raise PermissionError('noncanonical media subject')
        out[suffix]=sub
        if suffix=='excluded':
            if sub in links:raise PermissionError('excluded media actor has a link')
        else:
            if subjects[lane+'-'+suffix]!=sub:raise PermissionError('foreign media actor')
            out[suffix+'Native']=str(UUID(links[sub]))
    return out


def clip(*,key=KEY):
    lane,_=household(key)
    root=c.SITE/'volumes/jellyfin-media'/(lane+'-clips');path=root/'Field Clock.mp4'
    if not stat.S_ISDIR(root.lstat().st_mode) or list(root.iterdir())!=[path]:
        raise PermissionError('not the assigned disposable media library')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as stream:
        meta=os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or not 0<meta.st_size<=128<<20:
            raise PermissionError('unexpected media source')
        digest=hashlib.file_digest(stream,'sha256').hexdigest()
        if not c.unchanged_file(meta,path.lstat()):raise PermissionError('media changed')
        return digest


def scope(*,key=KEY):
    from fresh import resolve
    lane,cast=household(key)
    raw=c.PLAN.read_bytes()
    row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==key]
    case,spec=resolve(row,True)
    if case!=('jellyfin','stock-android' if key==PHONE else 'web') or dict(spec.settings)!={'PW_JELLYFIN_MODE':'sso'}:
        raise PermissionError('wrong playback client')
    if (os.path.lexists('/usr/share/p0/domain.json') or row['auth']!='sso' or
            (c.SITE/'inputs/jellyfin-full-case-profile').read_bytes()!=b'media-full-v1.0\n'):
        raise PermissionError('private media fixture required')
    for role,name in cast.items():
        actor=sp.check_output(['/usr/libexec/p0/site-commission','value',c.SITE,'media-'+lane+'-'+ROLES[role]],
                              timeout=10,stderr=sp.DEVNULL,text=True)
        if actor!=name:raise PermissionError('wrong media cast')
    def load(name):return json.loads((c.SITE/name).read_bytes(),object_pairs_hook=unique)
    actors=people(load('inputs/identity-realm.json')['users'],load('inputs/jellyfin-oidc-subjects.json'),
                  load('volumes/jellyfin-config/config/p0-media-links.json'),key=key)
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=key,planSha256=c.digest(raw),people=actors,clipSha256=clip(key=key))


def phone_devices(record,*,paired=False):
    """Check the server's native device rows, not just the local AVD inventory.

    Only valid at isolated boundaries: before device authorization, after the
    stock client signs in but before a browser enters, and after all logouts.
    Even inactive device rows are not proof of retirement. Never read tokens.
    """
    if record['journey']!=PHONE or type(paired) is not bool:raise PermissionError('wrong media device scope')
    viewer,visitor=(UUID(record['people'][role+'Native']).hex for role in ('viewer','visitor'))
    if viewer==visitor:raise PermissionError('overlapping native users')
    path=c.SITE/'volumes/jellyfin-config/data/jellyfin.db'
    def identity(p):
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise PermissionError('untrusted media database')
        return st.st_dev,st.st_ino
    before=identity(path)
    # Read the current WAL snapshot; immutable=1 would silently miss live changes.
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        db.execute('PRAGMA query_only=ON');db.execute('PRAGMA trusted_schema=OFF');db.execute('BEGIN')
        rows=db.execute('''SELECT u.Username,lower(replace(u.Id,'-','')),count(d.UserId)
          FROM Users u LEFT JOIN Devices d ON d.UserId=u.Id
          WHERE lower(replace(u.Id,'-','')) IN (?,?) OR u.Username IN (?,?)
          GROUP BY u.Id,u.Username ORDER BY u.Username LIMIT 3''',
          (viewer,visitor,'p0-media-phone-viewer','p0-media-phone-visitor')).fetchall()
    if before!=identity(path) or rows!=[('p0-media-phone-viewer',viewer,int(paired)),('p0-media-phone-visitor',visitor,0)]:
        raise PermissionError('unexpected media device inventory')


def observe(record,*,key=KEY):
    asset=record['asset']
    cast=household(key)[1]
    if (record!=dict(scope(key=key),asset=asset) or set(asset)!={'folder','item'} or len(set(asset.values()))!=2 or
            not all(re.fullmatch('[a-f0-9]{32}',v) for v in asset.values())):
        raise PermissionError('media resource changed')
    if key==PHONE:phone_devices(record)
    issuer.verify_subjects(list(cast.values()),[record['people'][name] for name in ROLES.values()],['']*3)
    return cache_read.private_container(Path('/usr/share/p0/images.tsv'),'jellyfin.oci','p0v3-vm-jellyfin',
                                        {cache_read.NETWORK+n for n in ('media-data','media-web')})


def enroll(record):
    key=record['journey'];household(key)
    c.register(c.SITE,c.GRANTS,key,record,lambda:observe(record,key=key))


def admit(raw,*,key=KEY):
    grant=json.loads(raw,object_pairs_hook=unique);record=grant['binding'];now=int(time.time())
    cast=household(key)[1]
    fields={'binding','until',*cast}
    reserve,lifetime=720,86400
    if key==PHONE:
        fields.update(('boot','operation'));reserve,lifetime=2700,3600
        if (grant.get('operation')!='pair-playback-once' or grant.get('boot')!=c.BOOT.read_text().strip()
                or os.path.lexists(c.SITE/'ca-claims'/(PHONE+'.reads'))):
            raise PermissionError('missing or spent playback pairing')
    if (set(grant)!=fields or type(grant['until']) is not int or
            not now+reserve<grant['until']<=now+lifetime or record['journey']!=key or
            any(grant[r]['subject']!=record['people'][suffix] for r,suffix in ROLES.items())):
        raise PermissionError('media grant changed')
    issuer.verify_credentials(grant,cast,cast.values())
    return record


def phone_operation(assessment):
    return c.verified_read(c.SITE,c.GRANTS,PHONE,lambda raw:admit(raw,key=PHONE),
                           lambda record:observe(record,key=PHONE),assessment=assessment)


def operation(assessment):
    return c.verified_read(c.SITE,c.GRANTS,KEY,admit,observe,assessment=assessment)

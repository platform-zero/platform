"""Manual verification against one externally armed synthetic repository. No recovery authority."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import time

import ca_custody as c
import gateway_grants as issuer
from journey_registry import unique

KEY='kopia.verify-repository'
CAST={'owner':'backupoperator','outsider':'backupdenied'}
AUDIT=Path('/run/p0-kopia-op/verified')
ARM=Path('/run/p0-kopia-custody/password')


def armed():
    # Inspect custody metadata only. Only the native operator opens this file.
    c.directory(ARM.parent)
    meta=ARM.lstat()
    if (meta.st_mode!=stat.S_IFREG|0o400 or meta.st_uid or meta.st_gid or meta.st_nlink!=1 or meta.st_size!=65):
        raise PermissionError('repository verification not armed')
    return meta.st_dev,meta.st_ino,meta.st_ctime_ns


def repository(root):
    if not stat.S_ISDIR(root.lstat().st_mode):raise PermissionError('invalid repository')
    total=0;rows=[]
    for path in root.rglob('*'):
        meta=path.lstat()
        if len(rows)>=4096:raise PermissionError('not the bounded synthetic repository')
        digest=None
        if stat.S_ISREG(meta.st_mode) and meta.st_nlink==1:
            total+=meta.st_size
            if total>128<<20:raise PermissionError('unexpected repository size')
            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as stream:
                digest=hashlib.file_digest(stream,'sha256').hexdigest()
                if not c.unchanged_file(meta,os.fstat(stream.fileno())):raise PermissionError('repository changed')
        elif not stat.S_ISDIR(meta.st_mode):raise PermissionError('unsafe repository entry')
        rows.append([str(path.relative_to(root)),meta.st_mode,meta.st_uid,meta.st_gid,digest])
    if not total:raise PermissionError('empty repository')
    return c.digest(c.encode(sorted(rows)))


def audit():
    data,meta=c.read_private(AUDIT,33,mode=0o600)
    if not re.fullmatch(rb'[0-9a-f]{32}\n',data) or meta.st_gid:raise PermissionError('invalid native verification ID')
    return data[:-1].decode('ascii'),meta


def scope():
    from fresh import resolve
    raw=c.PLAN.read_bytes();row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==KEY]
    resolve(row,True)
    if os.path.lexists('/usr/share/p0/domain.json') or row['auth']!='sso':raise PermissionError('private SSO required')
    for field,user in zip(('operator','denied'),CAST.values(),strict=True):
        value=sp.check_output(['/usr/libexec/p0/site-commission','value',c.SITE,'op-backup-'+field],
                              timeout=10,stderr=sp.DEVNULL,text=True)
        if value!=user:raise PermissionError('wrong backup operator')
    users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    subjects=[]
    for user in CAST.values():
        sub,=[u['id'] for u in users if u['username']==user];subjects.append(sub)
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=KEY,planSha256=c.digest(raw),subjects=subjects,
                repositorySha256=repository(c.SITE/'volumes/kopia-repository'))


def observe(record):
    if record!=scope():raise PermissionError('changed repository or backup roster')
    issuer.verify_subjects(list(CAST.values()),record['subjects'],['operators',''])
    return armed()


def enroll(record):
    def check():observe(record);audit()
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):
    grant=json.loads(raw,object_pairs_hook=unique);record=grant['binding'];now=int(time.time())
    if (set(grant)!={'binding','until','boot',*CAST} or type(grant['until']) is not int or
            grant['boot']!=c.BOOT.read_text().strip() or not now+600<grant['until']<=now+3600 or
            record['journey']!=KEY or record['subjects']!=[grant[r]['subject'] for r in CAST]):
        raise PermissionError('unexpected backup authorization')
    issuer.verify_credentials(grant,CAST,CAST.values())
    return record


@contextmanager
def operation(assessment):
    previous,original=audit()
    if time.time()-original.st_mtime<61:raise PermissionError('native verification cooldown')
    with c.verified_read(c.SITE,c.GRANTS,KEY,admit,observe,assessment=assessment) as raw:
        before,meta=audit()
        if before!=previous or not c.unchanged_file(original,meta):raise PermissionError('stale native receipt')
        yield c.encode(dict(json.loads(raw),previous=previous))
        latest,meta=audit()
        if latest==previous or os.path.samestat(meta,original):raise PermissionError('no new verification')

"""Installed, opt-in, read-only Forgejo issue and outsider witness."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import time

import cache_read
from ca_custody import GRANTS, PLAN, PREPARED, SITE, register, site_id, verified_read
from forgejo_case import check
from journey_registry import unique

KEY='forgejo.read-issue'
CONTRACT=dict(id=KEY,auth='direct',client='restricted-read',effects=['read'],
              witnesses=['original-accounts','private-issue','outsider-not-found'])
NAMES=('cafjpublisher','cafjreader','cafjdenied')
UNITS={'p0v3-vm-'+name for name in ('forgejo','caddy','postgres')}


def applicable(units,rows):
    return (len(units)==3 and {u['name'] for u in units}==UNITS and
            any(r['id']=='forgejo.collaborate' and r.get('auth')=='direct' for r in rows))


def scope():
    raw=PLAN.read_bytes();plan=json.loads(raw,object_pairs_hook=unique)
    if (os.path.lexists('/usr/share/p0/domain.json') or plan['schema']!=1 or
            not applicable(plan['units'],plan['functional']) or
            [r for r in plan['functional'] if r['id']==KEY]!=[CONTRACT]):
        raise PermissionError('dedicated direct Forgejo required')
    return dict(site=site_id(SITE,PREPARED),journey=KEY,planSha256=hashlib.sha256(raw).hexdigest())


def validate(record):
    expected=scope()
    if (not isinstance(record,dict) or set(record)!=set(expected)|{'subjects','repository','issue','tag'} or
            any(record[k]!=v for k,v in expected.items()) or not isinstance(record['tag'],str) or
            not re.fullmatch('[a-f0-9]{16}',record['tag'])):
        raise PermissionError('wrong review binding')
    ids=record['subjects']
    if (not isinstance(ids,list) or len(ids)!=3 or
            any(type(n) is not int or not 0<n<2**53 for n in [*ids,record['repository'],record['issue']]) or
            len(set(ids))!=3):raise PermissionError('wrong synthetic identities')


def observe(record):
    validate(record)
    owner=sp.check_output(['/usr/libexec/p0/site-commission','value',SITE,'owner-login'],
                          text=True,timeout=10,stderr=sp.DEVNULL).strip()
    if not owner or owner.lower() in NAMES:raise PermissionError('ordinary owner is not a testing identity')
    def container(name,*nets):
        image='postgres-timescale' if name=='postgres' else name
        return cache_read.private_container(Path('/usr/share/p0/images.tsv'),image+'.oci','p0v3-vm-'+name,
                                            {cache_read.NETWORK+n for n in nets})
    live=(container('caddy','ingress-control','forgejo-web'),container('forgejo','forgejo-web','forgejo-data'),
          container('postgres','db-admin','forgejo-data'))
    # All literals below are constants, positive integers or the validated hex
    # tag. Only a boolean leaves PostgreSQL; no token material or issue text.
    publisher,reader,denied=record['subjects'];repo=record['repository'];issue=record['issue'];tag=record['tag']
    check(f'''WITH actors AS (
        SELECT u.id FROM public."user" u WHERE u.is_active AND NOT u.is_admin AND u.type=0
          AND ((u.id={publisher} AND u.name='cafjpublisher') OR (u.id={reader} AND u.name='cafjreader')
            OR (u.id={denied} AND u.name='cafjdenied'))
    ), tokens AS (
        SELECT uid,scope FROM public.access_token WHERE uid IN ({reader},{denied})
    ) SELECT (SELECT count(*) FROM actors)=3
      AND (SELECT count(*) FROM tokens)=2 AND (SELECT count(DISTINCT uid) FROM tokens
          WHERE scope IN ('read:issue,read:user','read:user,read:issue'))=2
      AND NOT EXISTS (SELECT 1 FROM public.org_user WHERE uid IN ({publisher},{reader},{denied}))
      AND (SELECT count(*) FROM public.repository WHERE owner_id IN ({publisher},{reader},{denied}))=1
      AND EXISTS (SELECT 1 FROM public.repository WHERE id={repo} AND name='ca-review-{tag}'
          AND owner_id={publisher} AND is_private AND NOT is_fork AND NOT is_mirror)
      AND (SELECT count(*) FROM public.collaboration WHERE repo_id={repo} OR user_id IN ({reader},{denied}))=1
      AND EXISTS (SELECT 1 FROM public.collaboration WHERE repo_id={repo} AND user_id={reader} AND mode=1)
      AND (SELECT count(*) FROM public.issue WHERE repo_id={repo})=1
      AND EXISTS (SELECT 1 FROM public.issue WHERE id={issue} AND repo_id={repo} AND "index"=1 AND NOT is_pull
          AND NOT is_closed AND poster_id={publisher} AND name='P0 CA review {tag}' AND content='')
      AND NOT EXISTS (SELECT 1 FROM public."comment" WHERE issue_id={issue} AND type=0)''')
    return live


def enroll(record):
    validate(record)
    register(SITE,GRANTS,KEY,record,lambda:observe(record))


def admit(raw):
    grant=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(grant,dict) or set(grant)!={'binding','reader','outsider','until'}:
        raise PermissionError('unexpected issue grant')
    validate(grant['binding']);now=int(time.time())
    if (type(grant['until']) is not int or not now+600<grant['until']<=now+86400 or
            any(not isinstance(grant[k],str) or not re.fullmatch('[A-Za-z0-9_-]{32,128}',grant[k])
                for k in ('reader','outsider')) or grant['reader']==grant['outsider']):
        raise PermissionError('invalid issue credentials')
    return grant['binding']


def grant_for(*,assessment):
    return verified_read(SITE,GRANTS,KEY,admit,observe,assessment=assessment)

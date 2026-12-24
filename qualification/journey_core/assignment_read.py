"""Opt-in observation of one fixed assignment on a synthetic direct site only."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import time

from ca_custody import SITE, PREPARED, PLAN, GRANTS, site_id, register, verified_read
import cache_read
from journey_registry import unique

KEY='donetick.read-assignment'
NAMES=('cataskreader','cataskdenied')
ROLES=('reader','outsider')
CONTRACT=dict(id=KEY,auth='direct',client='restricted-read',effects=['read'],
              witnesses=['exact-title','assignee','daily-due'])
IMAGES=Path('/usr/share/p0/images.tsv')
TEMPLATE='555f88b93d28fbba4e6bfe5fee6fab22706125d6adbe621a408646e291e68478'


def scope():
    raw=PLAN.read_bytes()
    plan=json.loads(raw,object_pairs_hook=unique)
    if (os.path.lexists('/usr/share/p0/domain.json') or plan['schema']!=1 or
            sorted(u['name'] for u in plan['units'])!=['p0v3-vm-'+n for n in ('caddy','donetick','postgres')] or
            [r for r in plan['functional'] if r['id']==KEY]!=[CONTRACT] or
            not any(r['id']=='donetick.complete-task' and r.get('auth')=='direct' for r in plan['functional'])):
        raise PermissionError('dedicated private direct site required')
    return dict(site=site_id(SITE,PREPARED),journey=KEY,planSha256=hashlib.sha256(raw).hexdigest())


def validate(record):
    expected=scope()
    if (not isinstance(record,dict) or set(record)!=set(expected)|{'subjects','assignment'} or
            any(record[key]!=value for key,value in expected.items())):
        raise PermissionError('wrong assignment site or operation')
    ids=record['subjects']
    item=record['assignment']
    if (not isinstance(ids,list) or len(ids)!=2 or ids[0]==ids[1] or
            not isinstance(item,dict) or set(item)!={'id','title','dueMs'} or
            not isinstance(item['title'],str) or not re.fullmatch('P0 CA assignment [a-f0-9]{16}',item['title']) or
            any(type(value) is not int or not 0<value<2**53 for value in [*ids,item['id'],item['dueMs']]) or
            item['dueMs']%1000 or item['dueMs']>=253402300800000):
        raise PermissionError('invalid assignment or subjects')


def sql(statement,**values):
    # Only fixed queries, with quoted psql parameters. Never select a password,
    # a task body, a circle invite, or any user-supplied title.
    args=[flag for k,v in values.items() for flag in ('-v',f'{k}={v}')]
    command=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1',
             '-U','postgres','-d','donetick',*args]
    query="BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; SET LOCAL search_path=pg_catalog; "
    return sp.run(command,input=(query+statement+'; ROLLBACK;').encode(),capture_output=True,check=True,timeout=12).stdout


def actors():
    def field(key):
        return sp.check_output(['/usr/libexec/p0/site-commission','value',SITE,key],
                               timeout=10,stderr=sp.DEVNULL,text=True)
    if ((field('chore-assignee'),field('chore-visitor'))!=NAMES or field('owner-login') in ('',*NAMES) or
            field('owner-mail')!='off' or field('chore-roster')!='enrolled'):
        raise PermissionError('uncommissioned direct actors')
    # Bind both native IDs independently of whatever credentials arrive later.
    ids=sql("""SELECT id FROM public.users WHERE username IN (:'reader',:'denied')
               AND (SELECT count(*) FROM public.users)=3 ORDER BY username=:'reader' DESC""",
            reader=NAMES[0],denied=NAMES[1])
    if not re.fullmatch(rb'[1-9][0-9]{0,15}\n[1-9][0-9]{0,15}\n',ids):
        raise PermissionError('missing or ambiguous actors')
    return list(map(int,ids.splitlines()))


def deployment():
    raw=(SITE/'inputs/donetick-selfhosted.yaml').read_bytes()
    normalized,n=re.subn(rb'(?m)^  secret: [0-9a-f]{64}$',b'  secret: {{p0:hex:donetick-jwt}}',raw)
    if n!=1 or hashlib.sha256(normalized).hexdigest()!=TEMPLATE:
        raise PermissionError('unexpected native settings')
    def container(app,*nets):
        return cache_read.private_container(IMAGES,app+'.oci','p0v3-vm-'+app,{cache_read.NETWORK+n for n in nets})
    database = cache_read.private_container(IMAGES,'postgres-timescale.oci','p0v3-vm-postgres',
        {cache_read.NETWORK+n for n in ('db-admin','donetick-pg')})
    return (container('donetick','donetick-web','donetick-pg'),container('caddy','donetick-web','ingress-control'),
            database,hashlib.sha256(raw).hexdigest())


ASSIGNMENT="""SELECT (SELECT count(*) FROM public.chores)=1
 AND NOT EXISTS (SELECT FROM public.chore_histories)
 AND EXISTS (SELECT FROM public.chores WHERE id=:'task' AND name=:'title'
   AND created_by=:'member' AND assigned_to=:'member' AND frequency_type='daily'
   AND frequency=1 AND is_active AND extract(epoch FROM next_due_date)*1000=:'due')"""


def observe(record):
    validate(record)
    bound=deployment()
    task=record['assignment']
    if (actors()!=record['subjects'] or sql(ASSIGNMENT,task=task['id'],title=task['title'],
            member=record['subjects'][0],due=task['dueMs'])!=b't\n'):
        raise PermissionError('assignment or application identities changed')
    return bound


def enroll(record):
    validate(record)
    register(SITE,GRANTS,KEY,record,lambda:observe(record))


def admit(raw):
    grant=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(grant,dict) or set(grant)!={'binding','reader','outsider','until'}:
        raise PermissionError('wrong read grant')
    record=grant['binding']
    validate(record)
    now=int(time.time())
    if type(grant['until']) is not int or not now+600<grant['until']<=now+86400:
        raise PermissionError('assignment grant lifetime')
    for role,user in zip(ROLES,NAMES,strict=True):
        account=grant[role]
        if (not isinstance(account,dict) or set(account)!={'user','password'} or account['user']!=user or
                not isinstance(account['password'],str) or not re.fullmatch(r'[!-~]{16,128}',account['password'])):
            raise PermissionError('unapproved assignment login')
    if grant['reader']['password']==grant['outsider']['password']:
        raise PermissionError('shared login material')
    return record


def grant_for(*,assessment):
    return verified_read(SITE,GRANTS,KEY,admit,observe,assessment=assessment)

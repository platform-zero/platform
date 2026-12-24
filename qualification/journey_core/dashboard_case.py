"""One pinned synthetic dashboard. Never create, overwrite or delete by title."""
from contextlib import contextmanager
import json
import os
import re
import subprocess
import time
from uuid import UUID

import ca_custody as custody
import gateway_grants as issuer
from journey_registry import unique

KEY='grafana.save-dashboard'
ROLES=('owner','reader','outsider')
NAMES=('dashmaint','dashviewer','dashdenied')
GROUPS=('grafana-editors','grafana-viewers','')
EXPR='process_cpu_seconds_total{instance="prometheus:9090",job="prometheus"}'


def scope():
    raw=custody.PLAN.read_bytes()
    rows=json.loads(raw,object_pairs_hook=unique)['functional']
    row,=[r for r in rows if r['id']==KEY]
    from fresh import resolve
    resolve(row,True)
    if os.path.lexists('/usr/share/p0/domain.json') or row['auth']!='sso':
        raise PermissionError('private SSO required')
    def field(name):
        return subprocess.check_output(['/usr/libexec/p0/site-commission','value',custody.SITE,name],
                                       timeout=10,text=True,stderr=subprocess.DEVNULL)
    if (field('disjoint-case-actors')!='enrolled' or field('owner-login') in ('',*NAMES) or
            tuple(field('grafana-'+name) for name in ('maintainer','viewer','excluded'))!=NAMES):
        raise PermissionError('dedicated Grafana actors required')
    return dict(journey=KEY,site=custody.site_id(custody.SITE,custody.PREPARED),planSha256=custody.digest(raw))


# Select only the explicitly bound name. The title and version are the only
# values that may change. Hash the rest of the stored dashboard before login.
SQL="""BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
SELECT jsonb_build_array(value::jsonb #>> '{metadata,uid}',value::jsonb #>> '{spec,title}',
 (value::jsonb->'spec')-'title'-'version',
 (SELECT jsonb_agg(jsonb_build_array(u.id,u.login,o.role) ORDER BY u.login)
  FROM public.\"user\" u JOIN public.org_user o ON o.user_id=u.id
  WHERE u.login IN (:'editor',:'viewer',:'denied') AND NOT u.is_admin AND NOT u.is_disabled))
FROM public.resource WHERE resource='dashboards' AND namespace='default' AND name=:'uid';
ROLLBACK;"""


def stored(uid,subjects):
    if (not isinstance(uid,str) or not re.fullmatch('scrapes-[a-f0-9]{12}',uid) or
            not isinstance(subjects,list) or len(subjects)!=3 or len(set(subjects))!=3 or
            any(str(UUID(s))!=s for s in subjects)):
        raise PermissionError('invalid dashboard or subject pins')
    args=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1',
          '-U','postgres','-d','grafana','-v','uid='+uid]
    for role,subject in zip(('editor','viewer','denied'),subjects):args.extend(['-v',role+'='+subject])
    resource,title,spec,accounts=json.loads(subprocess.check_output(args,input=SQL.encode(),timeout=15,
                                              stderr=subprocess.DEVNULL),object_pairs_hook=unique)
    panel,=spec['panels'];target,=panel['targets']
    if (not resource or not re.fullmatch('Scrape readings [0-9a-f]{12}',title) or spec['tags']!=['private-journey'] or
            panel['title']!='Self-scrape CPU' or panel['datasource']['uid']!='p0-prometheus' or target['expr']!=EXPR or
            sorted(row[1:] for row in accounts)!=sorted([[subjects[0],'Editor'],[subjects[1],'Viewer']]) or
            any(type(row[0]) is not int or row[0]<=0 for row in accounts) or len({row[0] for row in accounts})!=2):
        raise PermissionError('wrong dashboard or actors')
    native={login:key for key,login,_ in accounts}
    return dict(uid=uid,resource=resource,specSha256=custody.digest(custody.encode(spec)),
                native=[native[s] for s in subjects[:2]]),title


def title_for(record,started=None):
    suffix=record['uid'][8:] if started is None else custody.digest(custody.encode([record['uid'],started]))[:12]
    return 'Scrape readings '+suffix


def observe(record):
    subjects=record['subjects']
    asset,_=stored(record['uid'],subjects)
    if record!=dict(scope(),subjects=subjects,**asset):raise PermissionError('dashboard binding changed')
    issuer.verify_subjects(NAMES,subjects,GROUPS)
    return custody.digest(custody.encode(record))


def enroll(record):
    def initial():
        observe(record)
        if stored(record['uid'],record['subjects'])[1]!=title_for(record):
            raise PermissionError('not an original synthetic import')
    custody.register(custody.SITE,custody.GRANTS,KEY,record,initial)


def admit(raw):
    grant=json.loads(raw,object_pairs_hook=unique)
    record=grant['binding'];now=int(time.time())
    if (set(grant)!={'binding','until',*ROLES} or type(grant['until']) is not int or not now+600<grant['until']<=now+86400 or
            record['journey']!=KEY or record['subjects']!=[grant[role]['subject'] for role in ROLES]):
        raise PermissionError('unbound dashboard authority')
    issuer.verify_credentials(grant,ROLES,NAMES)
    return record


@contextmanager
def operation(assessment):
    with custody.verified_read(custody.SITE,custody.GRANTS,KEY,admit,observe,assessment=assessment) as raw:
        record=admit(raw)
        claims=custody.SITE/'ca-claims'
        rows,_=custody.read_history(claims/(KEY+'.reads'),record,int(time.time()))
        intent=json.loads(custody.read_private(claims/(KEY+'.inflight'),4096,mode=0o600)[0])
        before=title_for(record,rows[-1]['started'] if rows else None)
        after=title_for(record,intent['started'])
        def check(expected):
            asset,title=stored(record['uid'],record['subjects'])
            if title!=expected or any(record[k]!=v for k,v in asset.items()):raise PermissionError('unverified dashboard save')
        if before==after or intent['assessment']!=assessment:raise PermissionError('repeated dashboard operation')
        check(before)
        yield custody.encode(dict(json.loads(raw),before=before,after=after))
        check(after)

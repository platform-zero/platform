"""Admission and failure fence for explicitly commissioned private gateway reads."""
import hashlib
import json
import re
import subprocess as sp
import time
from uuid import UUID

from journey_registry import unique
from ca_custody import SITE, PREPARED, PLAN, GRANTS, read_grant as read_grant, site_id, register, verified_read

IDENTITY = 'keycloak.return-to-consumer'
ACTORS = {IDENTITY:('caidentityoperator','caidentitydenied'),
          'prometheus.query-window':('cametricsoperator','cametricsdenied'),
          'node-exporter.scrape-exporter':('caexporteroperator','caexporterdenied')}
# Only an explicitly commissioned disposable FULLSSO roster can use these.
FIXTURES = {key:tuple(user.removeprefix('ca') for user in pair) for key,pair in ACTORS.items()}
CORPUS = 'searxng.search-local'
ACTORS[CORPUS] = ('cacorpusreader','cacorpusdenied')
FIXTURES[CORPUS] = ('searchreader','searchvisitor')
ROLES = ('owner','outsider')


def admit(grant,key,site,now,*,fixture=False):
    actors = FIXTURES if fixture else ACTORS
    if (key not in actors or set(grant)!={'site','journey','until','owner','outsider','planSha256'} or
            grant['site']!=site or str(UUID(site))!=site or grant['journey']!=key or
            type(grant['until']) is not int or not now+600<grant['until']<=now+86400 or
            grant['planSha256']!=hashlib.sha256(PLAN.read_bytes()).hexdigest()):
        raise PermissionError('invalid site, plan, scope or lifetime')
    verify_credentials(grant,ROLES,actors[key])


def verify_credentials(grant,roles,names):
    for role,name in zip(roles,names,strict=True):
        data = grant[role]
        if (set(data)!={'user','subject','password','secret'} or data['user']!=name or
                str(UUID(data['subject']))!=data['subject'] or
                not re.fullmatch(r'[!-~]{16,128}',data['password']) or
                not re.fullmatch(r'[A-Z2-7]{24,128}',data['secret'])):
            raise PermissionError('invalid returning account')
    if any(len({grant[r][field] for r in roles})!=len(roles) for field in ('secret','password','subject')):
        raise PermissionError('shared login material')


# Read only issuer metadata. Never select credential contents or trust a name
# to identify a replaced account. An ordinary site owner is never an actor.
ISSUER = b"""BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SELECT u.username,u.id,coalesce((SELECT string_agg(g.name,',' ORDER BY g.name)
  FROM public.user_group_membership m JOIN public.keycloak_group g ON g.id=m.group_id
  WHERE m.user_id=u.id AND g.realm_id=u.realm_id),'')
FROM public.user_entity u JOIN public.realm r ON r.id=u.realm_id
WHERE r.name='p0v3' AND r.enabled AND u.enabled AND u.email_verified
  AND u.service_account_client_link IS NULL AND u.username IN (:'allowed',:'denied',:'third')
  AND NOT EXISTS (SELECT FROM public.user_required_action a WHERE a.user_id=u.id)
  AND (SELECT count(*) FROM public.credential c WHERE c.user_id=u.id AND c.type='otp')=1
  AND (SELECT count(*) FROM public.credential c WHERE c.user_id=u.id AND c.type='password')=1
ORDER BY u.username;
ROLLBACK;
"""


def verify_accounts(grant):
    allowed = 'agents' if grant['journey']==CORPUS else 'operators'
    verify_subjects([grant[role]['user'] for role in ROLES],
                    [grant[role]['subject'] for role in ROLES],(allowed,''))


def verify_subjects(names,subjects,groups):
    first,second,*rest=names
    if len(rest)>1 or len(set(names))!=len(names):raise PermissionError('unrecognized subject set')
    owner = sp.check_output(['/usr/libexec/p0/site-commission','value',SITE,'owner-login'],
                            text=True,timeout=10,stderr=sp.DEVNULL)
    if not owner or owner in names:
        raise PermissionError('site owner cannot be an assurance actor')
    result = sp.run(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw',
                     '-v','ON_ERROR_STOP=1','-U','postgres','-d','keycloak',
                     '-v','allowed='+first,'-v','denied='+second,'-v','third='+names[-1]],
                    input=ISSUER,capture_output=True,timeout=15,check=True)
    expected = sorted(f'{name}|{subject}|{group}\n' for name,subject,group in zip(names,subjects,groups,strict=True))
    if result.stdout!=''.join(expected).encode():
        raise PermissionError('issuer does not match commissioned assurance subjects')


def prepared(key):
    if key not in ACTORS:
        raise PermissionError('unrecognized returning read')
    site=site_id(SITE,PREPARED)
    roster=sp.check_output(['/usr/libexec/p0/site-commission','value',SITE,'disjoint-operator-actors'],
                           text=True,timeout=10,stderr=sp.DEVNULL)
    if roster not in ('enrolled','off'):
        raise PermissionError('unrecognized operator roster')
    return site,roster=='enrolled'


def binding(grant):
    return {field:grant[field] for field in ('site','journey','planSha256')} | {
        'subjects':[grant[role]['subject'] for role in ROLES]}


def enroll(key,record,*,fixture=False):
    # Only an explicit owner action or the separate fresh commissioning
    # rehearsal holds the CA lock here. The timer never pins its first grant.
    site,disposable=prepared(key)
    actors=(FIXTURES if fixture else ACTORS)
    if (fixture!=disposable or key not in actors or not isinstance(record,dict) or
            set(record)!={'journey','site','planSha256','subjects'} or record['site']!=site or
            record['journey']!=key or record['planSha256']!=hashlib.sha256(PLAN.read_bytes()).hexdigest()):
        raise PermissionError('wrong subject commission')
    ids=record['subjects']
    if (not isinstance(ids,list) or len(ids)!=2 or ids[0]==ids[1] or
            any(not isinstance(value,str) or str(UUID(value))!=value for value in ids)):
        raise PermissionError('invalid subject pair')
    register(SITE,GRANTS,key,record,lambda:observe(record,fixture))


def observe(record,fixture):
    key=record['journey']
    if prepared(key)!=(record['site'],fixture) or record['planSha256']!=hashlib.sha256(PLAN.read_bytes()).hexdigest():
        raise PermissionError('site or roster changed')
    names=(FIXTURES if fixture else ACTORS)[key]
    verify_accounts({'journey':key,**{role:dict(user=user,subject=value)
                                     for role,user,value in zip(ROLES,names,record['subjects'],strict=True)}})
    if key==CORPUS:
        from private_corpus import verify
        return verify(fixture=fixture)
    return None


def grant_for(key,*,assessment=None):
    site,fixture=prepared(key)
    def admission(raw):
        grant=json.loads(raw,object_pairs_hook=unique)
        admit(grant,key,site,int(time.time()),fixture=fixture)
        return binding(grant)
    return verified_read(SITE,GRANTS,key,admission,lambda record:observe(record,fixture),assessment=assessment)

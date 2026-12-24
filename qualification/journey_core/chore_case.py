"""One manual circle invitation and task completion, never background re-enrollment."""
from contextlib import contextmanager
import json
import os
import time
from uuid import UUID

import assignment_read
import ca_custody as c
import gateway_grants as issuer
from journey_registry import unique
import task_case

KEY='donetick.complete-task'
CAST={'owner':'tasklead','reader':'taskdoer','outsider':'taskvisitor'}


def scope():
    from fresh import resolve
    plan=c.PLAN.read_bytes()
    row,=[r for r in json.loads(plan,object_pairs_hook=unique)['functional'] if r['id']==KEY]
    case,spec=resolve(row,True)
    if (os.path.lexists('/usr/share/p0/domain.json') or case!=('donetick','web') or
            spec.suite!='donetick-sso' or row['auth']!='sso'):
        raise PermissionError('expected private SSO chores')
    users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    subjects={}
    for name in CAST.values():
        user,=[u for u in users if u['username']==name]
        if str(UUID(user['id']))!=user['id'] or user['groups']!=['/users']:
            raise PermissionError('unexpected chore account')
        subjects[name]=user['id']
    if len(set(subjects.values()))!=3:raise PermissionError('shared chore account')
    return dict(journey=KEY,site=c.site_id(c.SITE,c.PREPARED),planSha256=c.digest(plan),subjects=subjects)


def observe(record):
    if scope()!=record:raise PermissionError('chore roster changed')
    names=list(CAST.values())
    issuer.verify_subjects(names,[record['subjects'][n] for n in names],['users']*3)
    return c.digest(c.encode(record))


def empty():
    if assignment_read.sql("""SELECT NOT EXISTS (SELECT FROM public.chores WHERE name LIKE 'Water basil %')
            AND NOT EXISTS (SELECT FROM public.chores ch JOIN public.users u ON ch.assigned_to=u.id
            WHERE u.username IN ('taskdoer','tasklead','taskvisitor'))""")!=b't\n':
        raise PermissionError('task fixture already occupied')


def enroll(record):
    def check():observe(record);empty()
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):
    data=json.loads(raw,object_pairs_hook=unique);record=data['binding'];now=int(time.time())
    if (set(data)!={'operation','boot','until','binding',*CAST} or data['operation']!='complete-task-once'
            or data['boot']!=c.BOOT.read_text().strip() or type(data['until']) is not int or not now+600<data['until']<=now+3600
            or record['journey']!=KEY or any(record['subjects'][n]!=data[r]['subject'] for r,n in CAST.items())
            or os.path.lexists(c.SITE/'ca-claims'/(KEY+'.reads'))):
        raise PermissionError('missing or spent task completion grant')
    issuer.verify_credentials(data,CAST,CAST.values())
    return record


@contextmanager
def operation(assessment,home,uid):
    def preflight(raw):
        result=admit(raw);empty();return result
    with c.verified_read(c.SITE,c.GRANTS,KEY,preflight,observe,assessment=assessment) as raw:
        yield raw
        task_case.verify(home,uid)

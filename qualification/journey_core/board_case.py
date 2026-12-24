"""One commissioned synthetic PLANKA board; keep its IDs, never delete by prefix."""
from contextlib import contextmanager
import json
import os
import re
from uuid import UUID
import ca_custody as c
import gateway_grants as issuer
import manual_case
from journey_registry import unique

KEY='planka.move-card'
OP='move-card-once'
CAST={'owner':'boardlead','member-a':'boardeditor','member-b':'boardviewer','outsider':'boardoutsider','nonmember':'boardexcluded'}
NOTICE=b'Disposable browser test site.\n'


def require(ok):
    if not ok:raise PermissionError('unverified private board')


def query(sql):
    return manual_case.witness('planka',sql)


def scope(*,initial=False):
    from fresh import resolve
    raw=c.PLAN.read_bytes();row,=[v for v in json.loads(raw,object_pairs_hook=unique)['functional'] if v['id']==KEY]
    case,spec=resolve(row,True);inputs=c.SITE/'inputs'
    require(not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso' and case==('planka','web') and
            spec.suite=='planka-sso' and spec.settings==(('PW_BOARD_MODE','sso'),) and (inputs/'fixture-terms.md').read_bytes()==NOTICE)
    users=json.loads((inputs/'identity-realm.json').read_bytes(),object_pairs_hook=unique)['users'];subjects=[]
    for name in CAST.values():
        actor,=[u for u in users if u['username']==name]
        require(actor['groups']==[] and actor['enabled'] is True and str(UUID(actor['id']))==actor['id']);subjects.append(actor['id'])
    require(len(set(subjects))==5)
    rows=query("""SELECT json_build_array(u.username,u.id::text,b.subject::text,u.role,
        u.terms_signature,u.terms_accepted_at IS NOT NULL) FROM public.p0_board_subject b JOIN public.user_account u ON u.id=b.user_id
        WHERE b.issuer='https://auth.p0.home.arpa/realms/p0v3' AND b.role=u.role AND NOT u.is_deactivated AND u.role<>'admin' LIMIT 5""")
    require(len(rows)==4);native={}
    for name,sub in zip(list(CAST.values())[:4],subjects[:4],strict=True):
        rec,=[r for r in rows if r[0]==name];require(re.fullmatch('[1-9][0-9]*',rec[1]) and rec[1] not in native.values())
        require(rec[2:]==[sub,'projectOwner' if name=='boardlead' else 'boardUser',None if initial else c.digest(NOTICE),not initial]);native[name]=rec[1]
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=KEY,planSha256=c.digest(raw),subjects=subjects,native=native)


def observe(record):
    require(record==scope())
    for group in (slice(0,3),slice(3,5)):
        names=list(CAST.values())[group];issuer.verify_subjects(names,record['subjects'][group],['']*len(names))
    return c.digest(c.encode(record))


COUNTS="""SELECT json_build_array((SELECT count(*) FROM public.project),(SELECT count(*) FROM public.board),
 (SELECT count(*) FROM public.list WHERE type='active'),(SELECT count(*) FROM public.card),
 (SELECT count(*) FROM public.comment),(SELECT count(*) FROM public.board_membership))"""


# The stock project creation transaction sets owner_project_manager_id only
# for private projects. There is no persisted project.type column.
SAVED="""SELECT json_build_array(p.id::text,b.id::text,l.id::text,d.id::text,c.id::text,
     p.name,b.name,l.name,d.name,c.name,m.text,pm.user_id::text,c.creator_user_id::text,m.user_id::text,
     (SELECT json_object_agg(user_id::text,role) FROM public.board_membership WHERE board_id=b.id))
     FROM public.project p JOIN public.project_manager pm ON pm.project_id=p.id AND pm.id=p.owner_project_manager_id
     JOIN public.board b ON b.project_id=p.id JOIN public.list l ON l.board_id=b.id AND l.type='active'
     JOIN public.list d ON d.board_id=b.id AND d.type='active' AND l.id<>d.id
     JOIN public.card c ON c.board_id=b.id AND c.list_id=d.id JOIN public.comment m ON m.card_id=c.id
     WHERE p.owner_project_manager_id IS NOT NULL LIMIT 2"""


def empty():
    require(query(COUNTS)==[[0,0,0,0,0,0]] and query(SAVED)==[])


def verify(record,tag):
    require(re.fullmatch('[0-9a-f]{12}',tag) and query(COUNTS)==[[1,1,2,1,1,3]])
    rows=query(SAVED)
    require(len(rows)==1);row=rows[0];native=record['native'];editor=native['boardeditor'];owner=native['boardlead']
    require(all(re.fullmatch('[1-9][0-9]*',v) for v in row[:5]) and row[2]!=row[3] and row[5:]==[
        'Private '+tag,'Handoff '+tag,'Inbox','Reviewed','Review '+tag,'Checked parcel '+tag,owner,editor,editor,
        {owner:'editor',editor:'editor',native['boardviewer']:'viewer'}]);return ':'.join(row[:5]).encode()


def enroll(record):
    def check():observe(record);empty()
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):return manual_case.admit(raw,KEY,CAST,OP)


@contextmanager
def operation(assessment,home,uid):
    from fresh import matches_receipt
    with manual_case.tagged(KEY,assessment,admit,observe,lambda *_:empty()) as (raw,record,tag):
        yield raw
        require(matches_receipt(home/'board.ids',verify(record,tag),uid=uid))

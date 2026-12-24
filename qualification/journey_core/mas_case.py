"""Read-only MAS binding witness after the disposable Matrix lane and browser."""
import json
from pathlib import Path
import subprocess as sp
from uuid import UUID

PROVIDER = 'provider.matrix-authentication-service'
CONTRACT = dict(id=PROVIDER,client='provider',witnesses=[
    'subject-binding','oidc-delegation','token-denial','device-authorization'])
ACTORS = ('chatalice','chatbob')
# Public MAS upstream identifier, shared with the original Element witness.
UPSTREAM = UUID('018bf6bf-045a-a575-ed2f-68e2441a15ea')
SQL = """SELECT u.username,l.subject,l.upstream_oauth_provider_id FROM users u JOIN upstream_oauth_links l USING (user_id)
WHERE u.username IN ('chatalice','chatbob') AND NOT u.can_request_admin ORDER BY u.username"""


def check(users,observed):
    expected = []
    for actor in ACTORS:
        user, = [entry for entry in users if entry['username']==actor]
        if user['groups']!=[] or not user['enabled']:
            raise PermissionError('unexpected Matrix actor')
        expected.append(f"{actor}|{UUID(user['id'])}|{UPSTREAM}")
    if len({line.split('|')[1] for line in expected})!=2 or observed!='\n'.join(expected)+'\n':
        raise PermissionError('MAS principal binding mismatch')


def verify():
    # Never infer registration from cached browser identity. The two distinct
    # Keycloak subjects must actually have been linked by MAS itself.
    users = json.loads(Path('/var/lib/p0/inputs/identity-realm.json').read_bytes())['users']
    result = sp.run(['podman','exec','--user','999','-e','PGOPTIONS=-cdefault_transaction_read_only=on',
                     'p0v3-vm-postgres','psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','mas','-c',SQL],
                    timeout=15,check=True,capture_output=True,text=True)
    check(users,result.stdout)


# Installed Element is an application exercise, not the MAS provider contract.
from contextlib import contextmanager
import os
import re
import ca_custody as c
import manual_case
import gateway_grants
from journey_registry import unique

KEY='element.encrypted-reply'
CAST={'member-a':'chatalice','member-b':'chatbob','nonmember':'chatvisitor'}
OP='encrypted-reply-once'
PHONE='element.phone-reply'
PHONE_OP='phone-reply-once'
PHONE_CAST={'member-a':'chatphonemembera','member-b':'chatphonememberb','nonmember':'chatphonenonmember'}
CALL='livekit.peer-call'
MOBILE='livekit.phone-call'
CALLS={CALL:'peer-call-once',MOBILE:'phone-call-once'}
CASTS={KEY:CAST,PHONE:PHONE_CAST,
       **{key:{role:prefix+role.replace('-','') for role in CAST} for key,prefix in ((CALL,'callweb'),(MOBILE,'callphone'))}}


def require(ok):
    if not ok:raise PermissionError('unverified Matrix conversation')


def query(database,sql):
    require(database in ('mas','synapse'))
    result=sp.run(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1',
                   '-U','postgres','-d',database],capture_output=True,check=True,timeout=12,
                  input=("BEGIN READ ONLY; SET LOCAL statement_timeout='5s';\n"+sql+';\nROLLBACK;').encode())
    require(len(result.stdout)<4096)
    return [json.loads(v) for v in result.stdout.splitlines()]


def scope(key=KEY):
    from fresh import resolve
    cast=CASTS[key];phone=key in (PHONE,MOBILE);rtc=key in CALLS
    raw=c.PLAN.read_bytes();row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==key]
    case,spec=resolve(row,True)
    require(not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso' and case==('livekit' if rtc else 'element','stock-android' if phone else 'web') and
            spec.suite==('element' if rtc else 'element-sso') and spec.args==(() if phone or rtc else ('--sso',)) and
            spec.settings==((('PW_LIVEKIT_MODE','sso'),) if rtc else ()))
    realm=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    subjects=[]
    for name in cast.values():
        actor,=[u for u in realm if u['username']==name]
        require(actor['enabled'] is True and actor['groups']==[] and str(UUID(actor['id']))==actor['id'])
        subjects.append(actor['id'])
    require(len(set(subjects))==3)
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=key,planSha256=c.digest(raw),subjects=subjects)


def links(key=KEY):
    names=','.join("'"+name+"'" for name in CASTS[key].values())
    return query('mas',f'''SELECT json_build_array(u.username,u.user_id,l.subject,l.upstream_oauth_provider_id,u.can_request_admin)
        FROM public.users u LEFT JOIN public.upstream_oauth_links l USING (user_id)
        WHERE u.username IN ({names}) ORDER BY u.username LIMIT 4''')


def bind(key=KEY):
    record=scope(key);rows=links(key)
    require(len(rows)==3 and len({str(UUID(row[1])) for row in rows})==3)
    for row,name,sub in zip(rows,CASTS[key].values(),record['subjects'],strict=True):
        require(row==[name,str(UUID(row[1])),sub,str(UPSTREAM),False])
    return dict(record,mas=[row[1] for row in rows])


def observe(record):
    key=record['journey']
    require(record==bind(key));gateway_grants.verify_subjects(list(CASTS[key].values()),record['subjects'],['']*3)
    return c.digest(c.encode(record))


def events(key=KEY):
    names=','.join("'@"+name+":matrix.p0.home.arpa'" for name in CASTS[key].values())
    return query('synapse',f'''SELECT json_build_array(e.room_id,e.event_id,e.sender,e.type,e.rejection_reason IS NULL)
        FROM public.events e WHERE e.sender IN ({names}) AND e.type IN ('m.room.encrypted','m.room.message')
        ORDER BY e.stream_ordering LIMIT 3''')


def preflight(key=KEY):
    record=scope(key);require(not links(key) and not events(key));return record


def enroll(record):
    key=record['journey']
    def ready():
        observe(record);require(not events(key))
        if key in (PHONE,MOBILE):require(not sessions(record))
        if key in CALLS:require(not rooms(key))
    c.register(c.SITE,c.GRANTS,key,record,ready)


def admit(raw):return manual_case.admit(raw,KEY,CAST,OP,reserve=900)


def conversation(key=KEY):
    first,reply=events(key);room=first[0]
    require(re.fullmatch('![A-Za-z0-9_./:+-]{8,200}',room) and first[1]!=reply[1])
    for row,name in zip((first,reply),list(CASTS[key].values())[:2],strict=True):
        require(re.fullmatch(r'\$[A-Za-z0-9_+/=-]{10,120}',row[1]) and
                row==[room,row[1],'@'+name+':matrix.p0.home.arpa','m.room.encrypted',True])
    return ('\n'.join([room,first[1],reply[1]])+'\n').encode()


@contextmanager
def operation(assessment,home,uid):
    from fresh import matches_receipt
    def unused(*_):require(not events())
    with manual_case.tagged(KEY,assessment,admit,observe,unused) as (raw,record,tag):
        yield raw
        require(matches_receipt(home/'conversation',conversation(),uid=uid))


def phone_admit(raw,*,key=PHONE):
    require(key in (PHONE,MOBILE))
    return manual_case.admit(raw,key,CASTS[key],PHONE_OP if key==PHONE else CALLS[key],reserve=2700)


def sessions(record):
    require(record['journey'] in (PHONE,MOBILE))
    member=str(UUID(record['mas'][1]))
    rows=query('mas',f'''SELECT json_build_array(s.oauth2_session_id,c.is_static,s.finished_at IS NOT NULL,
        ARRAY(SELECT substring(v from 'client:device:([A-Za-z0-9_-]+)$') FROM unnest(s.scope_list) v
              WHERE v LIKE 'urn:matrix:%client:device:%')) FROM public.oauth2_sessions s
        JOIN public.oauth2_clients c USING (oauth2_client_id) WHERE s.user_id='{member}'
        ORDER BY s.created_at,s.oauth2_session_id LIMIT 3''')
    for sid,static,ended,devices in rows:
        require(str(UUID(sid))==sid and type(static)==type(ended)==bool and len(devices)==1 and
                re.fullmatch('[A-Za-z0-9_-]{6,100}',devices[0]))
    return rows


def paired(record):
    web,native=sessions(record)
    require(web[1:3]==[True,False] and native[1:3]==[False,False] and web[3]!=native[3] and web[0]!=native[0])
    return web,native


def retired(record,pair):
    web,native=pair
    require(sessions(record)==[web,[native[0],False,True,native[3]]])


@contextmanager
def phone_operation(assessment,key=PHONE):
    def unused(record,tag):
        require(not events(key) and not sessions(record))
        if key==MOBILE:require(not rooms(key))
    with manual_case.tagged(key,assessment,lambda raw:phone_admit(raw,key=key),observe,unused) as (raw,record,tag):
        yield raw
        if key==PHONE:conversation(key)
        else:call_receipt(key)


def rooms(key):
    require(key in CALLS)
    actor=CASTS[key]['member-a']
    return query('synapse',f'''SELECT json_build_array(room_id) FROM public.events WHERE type='m.room.create'
        AND sender='@{actor}:matrix.p0.home.arpa' ORDER BY stream_ordering LIMIT 2''')


def call_receipt(key):
    (room,),=rooms(key);require(re.fullmatch('![A-Za-z0-9_./:+-]{8,200}',room))
    members=query('synapse',f'''SELECT json_build_array(state_key) FROM public.current_state_events
        WHERE room_id='{room}' AND type='m.room.member' AND membership='join' ORDER BY state_key LIMIT 3''')
    require(members==[['@'+CASTS[key][r]+':matrix.p0.home.arpa'] for r in ('member-a','member-b')])
    return (room+'\n').encode()


def call_admit(raw):return manual_case.admit(raw,CALL,CASTS[CALL],CALLS[CALL],reserve=1800)


@contextmanager
def call_operation(assessment,home,uid):
    from fresh import matches_receipt
    def unused(*_):require(not rooms(CALL))
    with manual_case.tagged(CALL,assessment,call_admit,observe,unused) as (raw,record,tag):
        yield raw
        require(matches_receipt(home/'call-room',call_receipt(CALL),uid=uid))

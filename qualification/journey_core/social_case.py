"""One direct, two-party synthetic exchange, distinct from the phone roster."""
from contextlib import contextmanager
import json
import os
import re
import manual_case
from manual_case import token as token
from uuid import UUID
import ca_custody as c
import gateway_grants as issuer
from journey_registry import unique

KEY='mastodon.private-mention'
CAST={'owner':'socialwriter','reader':'labreader','outsider':'labvisitor','nonmember':'socialexcluded'}
OP='direct-reply-once'
PHONE='mastodon.phone-mention'
PHONE_CAST={'owner':'socialphonereceiver','reader':'socialphoneposter','outsider':'socialphonevisitor'}
PHONE_OP='phone-mention-once'


def require(ok):
    if not ok:raise PermissionError('unverified private conversation')


def query(sql):
    return manual_case.witness('mastodon',sql)


def scope(key=KEY):
    from fresh import resolve
    cast,client={KEY:(CAST,'web'),PHONE:(PHONE_CAST,'stock-android')}[key]
    raw=c.PLAN.read_bytes()
    row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==key]
    case,spec=resolve(row,True)
    require(not os.path.lexists('/usr/share/p0/domain.json') and row['auth']=='sso' and
            case==('mastodon',client) and spec.suite=='mastodon-sso' and spec.settings==(('PW_SOCIAL_MODE','sso'),))
    users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    subjects=[]
    for name in cast.values():
        actor,=[u for u in users if u['username']==name]
        require(actor['groups']==[] and actor['enabled'] is True and str(UUID(actor['id']))==actor['id'])
        subjects.append(actor['id'])
    require(len(set(subjects))==len(cast))
    names=','.join("'"+n+"'" for n in cast.values())
    rows=query(f"""SELECT json_build_array(a.username,a.id::text,i.uid,
        u.confirmed_at IS NOT NULL AND NOT u.disabled AND u.approved AND a.suspended_at IS NULL
        AND (a.actor_type IS NULL OR a.actor_type='Person') AND i.provider='openid_connect')
        FROM public.accounts a LEFT JOIN public.users u ON u.account_id=a.id
        LEFT JOIN public.identities i ON i.user_id=u.id
        WHERE a.domain IS NULL AND a.username IN ({names}) LIMIT 5""")
    native={name:dict(id=uid,sub=sub) for name,uid,sub,ok in rows if ok is True and isinstance(uid,str) and re.fullmatch('[1-9][0-9]*',uid)}
    require(len(rows)==len(native)==len({a['id'] for a in native.values()})==3 and
            [native[n]['sub'] for n in list(cast.values())[:3]]==subjects[:3])
    return dict(journey=key,site=c.site_id(c.SITE,c.PREPARED),planSha256=c.digest(raw),subjects=subjects,native=native)


def observe(record):
    require(record==scope())
    for i in (0,2):issuer.verify_subjects(list(CAST.values())[i:i+2],record['subjects'][i:i+2],['',''])
    return c.digest(c.encode(record))


def inventory(record,tag=None):
    pins=record['native'];ids=[pins[n]['id'] for n in list(CAST.values())[:3]]
    require(all(isinstance(i,str) and re.fullmatch('[1-9][0-9]*',i) for i in ids))
    # No body leaves the database. Compare only an operation-derived synthetic marker.
    require(tag is None or re.fullmatch('[a-f0-9]{12}',tag))
    rows=query(f"""SELECT json_build_array(s.id::text,s.account_id::text,s.in_reply_to_id::text,
        s.visibility=3 AND s.deleted_at IS NULL AND s.reblog_of_id IS NULL,
        CASE WHEN s.account_id={ids[0]} THEN s.text='@labreader Parcel {tag}' ELSE s.text='@socialwriter Received Parcel {tag}' END,
        (SELECT json_agg(m.account_id::text) FROM public.mentions m WHERE m.status_id=s.id),
        (SELECT json_agg(a.account_id=s.account_id AND a.description='Blue parcel with a yellow label') FROM public.media_attachments a WHERE a.status_id=s.id))
        FROM public.statuses s WHERE s.account_id IN ({','.join(ids)}) ORDER BY s.in_reply_to_id NULLS FIRST LIMIT 3""")
    if tag is None:require(not rows);return
    require(len(rows)==2 and all(isinstance(r[0],str) and re.fullmatch('[1-9][0-9]*',r[0]) and r[3] is True and r[4] is True for r in rows))
    post,reply=rows
    require(post[0]!=reply[0] and post[1:3]==[ids[0],None] and reply[1:3]==[ids[1],post[0]] and
            post[5:]==[[ids[1]],[True]] and reply[5:]==[[ids[0]],None])


def phone_inventory(record,tag=None):
    ids=[record['native'][n]['id'] for n in PHONE_CAST.values()]
    require(record['journey']==PHONE and len(set(ids))==3 and all(re.fullmatch('[1-9][0-9]*',i) for i in ids))
    require(tag is None or re.fullmatch('[a-f0-9]{12}',tag))
    rows=query(f"""SELECT json_build_array(s.id::text,s.account_id::text,
        s.visibility=3 AND s.deleted_at IS NULL AND s.reblog_of_id IS NULL AND s.in_reply_to_id IS NULL,
        s.text='@socialphonereceiver Phone parcel {tag}',
        (SELECT json_agg(m.account_id::text) FROM public.mentions m WHERE m.status_id=s.id),
        NOT EXISTS(SELECT FROM public.media_attachments a WHERE a.status_id=s.id))
        FROM public.statuses s WHERE s.account_id IN ({','.join(ids)}) LIMIT 2""")
    if tag is None:require(not rows);return
    row,=rows
    require(re.fullmatch('[1-9][0-9]*',row[0]) and row[1:]==[ids[1],True,True,[ids[0]],True])


def phone_observe(record):
    require(record==scope(PHONE))
    issuer.verify_subjects(list(PHONE_CAST.values()),record['subjects'],['']*3)
    phone_tokens(record,paired=False)
    return c.digest(c.encode(record))


def phone_tokens(record,*,paired):
    poster=record['native'][PHONE_CAST['reader']]['id']
    require(record['journey']==PHONE and re.fullmatch('[1-9][0-9]*',poster))
    rows=query(f"""SELECT json_build_array(t.id::text,t.application_id::text,t.revoked_at IS NULL)
        FROM public.oauth_access_tokens t JOIN public.users u ON u.id=t.resource_owner_id
        JOIN public.oauth_applications a ON a.id=t.application_id
        WHERE u.account_id={poster} AND t.revoked_at IS NULL
        AND a.redirect_uri='org.joinmastodon.android-auth://callback' LIMIT 2""")
    if not paired:require(not rows);return
    token,app,active=rows[0]
    require(len(rows)==1 and active is True and all(re.fullmatch('[1-9][0-9]*',n) for n in (token,app)))
    return token,app


def retired(record,token,app):
    poster=record['native'][PHONE_CAST['reader']]['id']
    require(record['journey']==PHONE and all(re.fullmatch('[1-9][0-9]*',n) for n in (poster,token,app)))
    require(query(f"""SELECT json_build_array(t.revoked_at IS NOT NULL)
        FROM public.oauth_access_tokens t JOIN public.users u ON u.id=t.resource_owner_id
        WHERE t.id={token} AND t.application_id={app} AND u.account_id={poster}""")==[[True]])
    phone_tokens(record,paired=False)


def enroll(record):
    def check():
        if record['journey']==PHONE:phone_observe(record);phone_inventory(record)
        else:observe(record);inventory(record)
    require(record['journey'] in (KEY,PHONE))
    c.register(c.SITE,c.GRANTS,record['journey'],record,check)


def phone_admit(raw,*,key=PHONE):
    require(key==PHONE)
    return manual_case.admit(raw,key,PHONE_CAST,PHONE_OP,reserve=2700)


@contextmanager
def phone_operation(assessment):
    with manual_case.tagged(PHONE,assessment,phone_admit,phone_observe,
                            lambda record,_:phone_inventory(record)) as (raw,record,tag):
        yield raw
        phone_inventory(record,tag)


def admit(raw):
    return manual_case.admit(raw,KEY,CAST,OP)


@contextmanager
def operation(assessment):
    with manual_case.tagged(KEY,assessment,admit,observe,lambda record,_:inventory(record)) as (raw,record,tag):
        yield raw
        inventory(record,tag)

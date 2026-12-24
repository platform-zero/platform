"""Bind disjoint synthetic households; only the web pair has a returning grant."""
from contextlib import contextmanager
import json
import os
import re
import subprocess as sp
import time
from uuid import UUID

import ca_custody as c
import gateway_grants as issuer
from journey_registry import unique

KEY='homeassistant.toggle-virtual'
CAST={'owner':'homewebobserver','reader':'homewebresident','outsider':'homewebexcluded'}
HALL='input_boolean.web_hall_switch'
LAMP='input_boolean.web_porch_lamp'


PHONE='homeassistant.phone-trigger'


def household(key):
    if key not in (KEY,PHONE):raise PermissionError('wrong household')
    lane='phone' if key==PHONE else 'web'
    cast={role:name.replace('homeweb','home'+lane) for role,name in CAST.items()}
    return lane,cast,HALL.replace('web_',lane+'_'),LAMP.replace('web_',lane+'_')


def bindings(users,auth,key=KEY):
    lane,cast,_,_=household(key)
    people={}
    for role,name in cast.items():
        sub,=[u['id'] for u in users if u['username']==name]
        if str(UUID(sub))!=sub:raise PermissionError('noncanonical issuer identity')
        people[role]={'sub':sub}
        subject=c.digest(('https://auth.p0.home.arpa/realms/p0v3.'+sub).encode())
        matches=[v for v in auth['credentials'] if v['auth_provider_type']=='auth_oidc' and
                 v['auth_provider_id']=='default' and v['data']=={'sub':subject}]
        if role=='outsider':
            if matches:raise PermissionError('excluded household member admitted')
            continue
        cred,=matches
        user,=[u for u in auth['users'] if u['id']==cred['user_id']]
        if (not re.fullmatch('[0-9a-f]{32}',user['id']) or user['name']!=f'House {lane} '+name.removeprefix('home'+lane) or
                user['is_owner'] is not False or user['group_ids']!=['system-users'] or
                user['is_active'] is not True or user['system_generated'] is not False or
                [v for v in auth['credentials'] if v['user_id']==user['id']]!=[cred]):
            raise PermissionError('unexpected Home Assistant role')
        people[role]['id']=user['id']
    if len({p['sub'] for p in people.values()})!=3 or people['owner']['id']==people['reader']['id']:
        raise PermissionError('shared household actor')
    return people


def scope(key=KEY):
    from fresh import resolve
    lane,cast,hall,lamp=household(key)
    raw=c.PLAN.read_bytes()
    row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==key]
    resolve(row,True)
    if os.path.lexists('/usr/share/p0/domain.json') or row['auth']!='sso':raise PermissionError('private SSO required')
    for name in cast.values():
        slot=f'home-{lane}-'+name.removeprefix('home'+lane)
        value=sp.check_output(['/usr/libexec/p0/site-commission','value',c.SITE,slot],
                              timeout=10,stderr=sp.DEVNULL,text=True)
        if value!=name:raise PermissionError('wrong resident roster')
    root=c.SITE/'volumes/homeassistant-config'
    def load(path):return json.loads(path.read_bytes(),object_pairs_hook=unique)
    users=load(c.SITE/'inputs/identity-realm.json')['users']
    people=bindings(users,load(root/'.storage/auth')['data'],key)
    rules=load(root/'automations.yaml')
    rule,=[r for r in rules if r['id']==lane+'_porch_rule']
    expected=dict(id=lane+'_porch_rule',alias=lane.title()+' porch lamp rule',mode='single',
                  triggers=[{'trigger':'state','entity_id':hall,'from':'off','to':'on'}],
                  actions=[{'action':'input_boolean.turn_on','target':{'entity_id':lamp}}])
    panel=load(root/(lane+'-controls.json'))
    card=dict(type='entities',title='House controls',show_header_toggle=False,entities=[hall,lamp])
    if (rule!=expected or len(rules)!=2 or {r['id'] for r in rules}!={'web_porch_rule','phone_porch_rule'} or
            any(entity in json.dumps(r) for entity in (hall,lamp) for r in rules if r!=rule) or
            panel!=dict(views=[dict(title='Hall',path='hall',cards=[card])])):
        raise PermissionError('unrecognized household automation')
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=key,planSha256=c.digest(raw),people=people,
                fixtureSha256=c.digest(c.encode([rules,panel])))


def observe(record,*,key=KEY):
    _,cast,_,_=household(key)
    if record!=scope(key):raise PermissionError('household identity or fixture changed')
    issuer.verify_subjects(list(cast.values()),[record['people'][r]['sub'] for r in cast],['']*3)
    return c.digest(c.encode(record))


def history(after=0,*,key=KEY):
    _,_,hall,lamp=household(key)
    sql="""BEGIN READ ONLY;
SELECT s.state_id,m.entity_id,s.state FROM public.states s JOIN public.states_meta m USING(metadata_id)
WHERE m.entity_id IN (:'hall',:'lamp') AND s.state_id>:'after'
ORDER BY s.state_id DESC LIMIT 16;
COMMIT;"""
    raw=sp.check_output(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw',
        '-v','ON_ERROR_STOP=1','-U','postgres','-d','recorder','-v','hall='+hall,'-v','lamp='+lamp,'-v','after='+str(after)],
        input=sql.encode(),timeout=12,stderr=sp.DEVNULL)
    rows=[]
    for line in reversed(raw.decode().splitlines()):
        index,entity,state=line.split('|')
        if int(index)<=after or entity not in (hall,lamp):raise PermissionError('invalid recorder row')
        after=int(index);rows.append((after,entity,state))
    return rows


def ready(*,key=KEY):
    _,_,hall,lamp=household(key)
    rows=history(key=key)
    if {entity:state for _,entity,state in rows}!={hall:'off',lamp:'off'}:
        raise PermissionError('virtual devices not reset')
    return rows[-1][0]


def enroll(record):
    key=record['journey']
    def check():observe(record,key=key);ready(key=key)
    household(key)
    c.register(c.SITE,c.GRANTS,key,record,check)


def admit(raw,*,key=KEY):
    _,cast,_,_=household(key)
    grant=json.loads(raw,object_pairs_hook=unique);now=int(time.time());record=grant['binding']
    fields={'binding','until',*cast}
    minimum,maximum=600,86400
    if key==PHONE:
        fields.update(('boot','operation'))
        minimum,maximum=1800,3600
        if grant.get('operation')!='pair-phone-once' or grant.get('boot')!=c.BOOT.read_text().strip():
            raise PermissionError('no pairing authorization')
    if (set(grant)!=fields or type(grant['until']) is not int or
            not now+minimum<grant['until']<=now+maximum or record['journey']!=key or
            any(grant[r]['subject']!=record['people'][r]['sub'] for r in cast)):
        raise PermissionError('wrong household grant')
    issuer.verify_credentials(grant,cast,cast.values())
    return record


@contextmanager
def operation(assessment):
    with c.verified_read(c.SITE,c.GRANTS,KEY,admit,observe,assessment=assessment) as raw:
        start=ready()
        yield raw
        verify_reset(start,KEY)


def verify_reset(start,key):
    _,_,hall,lamp=household(key)
    deadline=time.monotonic()+30
    expected=[(hall,'on'),(lamp,'on'),(hall,'off'),(lamp,'off')]
    while True:
        rows=history(start,key=key);seen=[(entity,state) for _,entity,state in rows]
        if seen==expected and ready(key=key)==rows[-1][0]:break
        if seen!=expected[:len(seen)] or time.monotonic()>=deadline:
            raise PermissionError('missing, duplicate or unrelated recorder changes')
        time.sleep(1)


def check_pairing(home,template):
    return check_phone_grant(home,template,PHONE,admit)


def check_phone_grant(home,template,key,verify):
    from android_template import Template
    if (type(template) is not Template or template.retired or not template.master or
            getattr(template,'pairing_spent',False) or os.path.lexists(c.GRANTS/(key+'.json'))):
        raise PermissionError('expected unused private phone clone')
    claims=c.SITE/'ca-claims'
    c.clear_publications(claims,key)
    raw,_=c.read_grant(c.GRANTS/(key+'.inflight'))
    binding=verify(raw,key=key)
    intent=json.loads(c.read_private(claims/(key+'.inflight'),4096,mode=0o600)[0],object_pairs_hook=unique)
    import social_case,files_case,mas_case
    expected=raw
    if key in (social_case.PHONE,files_case.PHONE,mas_case.PHONE,mas_case.MOBILE):
        expected=c.encode(dict(json.loads(raw,object_pairs_hook=unique),tag=social_case.token(binding,intent)))
    if (intent!=c.read_intent(binding,intent) or intent['boot']!=c.BOOT.read_text().strip() or
            c.read_grant(claims/(key+'.actors'))[0]!=c.encode(binding) or
            os.path.lexists(claims/(key+'.reads')) or (home/'grant.json').read_bytes()!=expected):
        raise PermissionError('missing original phone authorization')
    template.pairing_spent=True


@contextmanager
def phone_operation(assessment):
    # One manual pairing per enrollment. No recurring mobile registrations
    # until independent retirement of the original device is supported.
    def once(raw):
        record=admit(raw,key=PHONE)
        if os.path.lexists(c.SITE/'ca-claims'/(PHONE+'.reads')):
            raise PermissionError('prior phone registration')
        return record
    with c.verified_read(c.SITE,c.GRANTS,PHONE,once,lambda r:observe(r,key=PHONE),assessment=assessment) as raw:
        start=ready(key=PHONE)
        yield raw
        verify_reset(start,PHONE)

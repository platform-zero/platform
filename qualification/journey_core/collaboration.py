"""Manual private Forgejo collaboration. Stop at three repositories; never delete by prefix."""
from contextlib import contextmanager
import json
import os
import re
import time
from uuid import UUID

import ca_custody as c
import forgejo_case as forge
import gateway_grants as issuer
from journey_registry import unique

KEY='forgejo.collaborate'
CAST=dict(zip(('owner','reader','outsider','nonmember'),(*forge.ROLES,'fjexcluded'),strict=True))
LIMIT=3


def scope():
    from fresh import resolve
    raw=c.PLAN.read_bytes()
    row,=[r for r in json.loads(raw,object_pairs_hook=unique)['functional'] if r['id']==KEY]
    case,spec=resolve(row,True)
    if (os.path.lexists('/usr/share/p0/domain.json') or row['auth']!='sso' or
            case!=('forgejo','web') or spec.suite!='forgejo-sso'):
        raise PermissionError('not a private Forgejo installation')
    users=json.loads((c.SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    denied,=[u for u in users if u['username']=='fjexcluded']
    subjects=dict(zip(forge.ROLES,forge.actors('sso'),strict=True),fjexcluded=denied['id'])
    if denied['groups'] or str(UUID(denied['id']))!=denied['id'] or len(set(subjects.values()))!=4:
        raise PermissionError('wrong Forgejo exclusion')
    return dict(site=c.site_id(c.SITE,c.PREPARED),journey=KEY,planSha256=c.digest(raw),subjects=subjects)


def observe(record):
    if record!=scope():raise PermissionError('Forgejo issuer binding changed')
    names=list(CAST.values());groups=['developers']*3+['']
    for start in (0,2):
        pair=names[start:start+2]
        issuer.verify_subjects(pair,[record['subjects'][name] for name in pair],groups[start:start+2])
    return c.digest(c.encode(record))


def inventory(subjects,tags):
    if (len(tags)>LIMIT or len(set(tags))!=len(tags) or any(not re.fullmatch('[a-f0-9]{12}',t) for t in tags)
            or str(UUID(subjects[0]))!=subjects[0]):
        raise PermissionError('invalid collaboration window')
    expected=','.join("'handover-"+t+"'" for t in sorted(tags))
    forge.check(f'''SELECT ARRAY(SELECT r.name::text FROM public.repository r JOIN public."user" u ON u.id=r.owner_id
        WHERE u.name='{subjects[0]}' ORDER BY r.name COLLATE "C")=ARRAY[{expected}]::text[]''')
    for tag in tags:forge.verify(('sso',subjects,tag))


def enroll(record):
    def check():
        observe(record)
        inventory(forge.actors('sso'),[])
    c.register(c.SITE,c.GRANTS,KEY,record,check)


def admit(raw):
    grant=json.loads(raw,object_pairs_hook=unique);record=grant['binding'];now=int(time.time())
    if (set(grant)!={'binding','until','boot','operation',*CAST} or grant['boot']!=c.BOOT.read_text().strip()
            or grant['operation']!='bounded-collaboration' or type(grant['until']) is not int
            or not now+720<grant['until']<=now+3600 or record['journey']!=KEY
            or any(grant[role]['subject']!=record['subjects'][name] for role,name in CAST.items())):
        raise PermissionError('invalid private collaboration authority')
    issuer.verify_credentials(grant,CAST,CAST.values())
    return record


def token(record,row):
    return c.digest(c.encode([KEY,record['site'],row['boot'],row['started']]))[:12]


@contextmanager
def operation(assessment,home):
    claims=c.SITE/'ca-claims'
    def previous(record):
        rows,_=c.read_history(claims/(KEY+'.reads'),record,int(time.time()))
        if len(rows)>=LIMIT:raise PermissionError('repository retention limit reached')
        return [token(record,r) for r in rows]
    def preflight(raw):
        record=admit(raw)
        previous(record)
        return record
    with c.verified_read(c.SITE,c.GRANTS,KEY,preflight,observe,assessment=assessment) as raw:
        record=admit(raw);prior=previous(record);subjects=forge.actors('sso')
        intent=json.loads(c.read_private(claims/(KEY+'.inflight'),4096,mode=0o600)[0])
        if intent!=c.read_intent(record,intent) or intent['assessment']!=assessment:
            raise PermissionError('unrelated collaboration intent')
        tag=token(record,intent)
        inventory(subjects,prior)
        forge.check(f"SELECT NOT EXISTS (SELECT FROM public.repository WHERE lower_name='handover-{tag}')")
        with (home/'forgejo-run').open('x') as out:out.write(tag)
        yield raw
        inventory(subjects,[*prior,tag])

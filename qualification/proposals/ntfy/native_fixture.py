"""Review-only r3 fixture protocol. No CLI, credentials, subprocess or network.

The privileged staging/custody adapter is deliberately not shipped. All values
returned by the private reader are commitments; callers must not print rows.
"""
import hashlib
import json
import re

TOPIC = 'webservices-alerts'
SUB, VIS, PUB = 'ntfy-subscriber', 'ntfy-visitor', 'ntfy-publisher'
USERS = (SUB, VIS, PUB)
ACL = ((SUB, TOPIC, 1, 0), (PUB, TOPIC, 0, 1))
WEEK = 7 * 24 * 60 * 60


class Refused(ValueError):
    def __init__(self):
        super().__init__('ntfy-original-refused')


def require(condition):
    if not condition:
        raise Refused()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(',', ':')).encode('ascii')).hexdigest()


def install(staging):
    """Only an independently admitted fresh NTFY1 INSTALL may supply this adapter.
    Intent is exclusive and durable BEFORE issuance; no recovery path here.
    """
    staging.require_fresh_opt_in_empty_volume()
    staging.claim_install_intent()
    staging.stage_fresh_auth_with_absent_cache()  # selected r3 serve creates the cache natively, before publish
    for name in USERS:
        staging.create_regular_user(name)  # unrelated random password; only PUB retained pending INSTALL
    for row in ACL:
        staging.grant_exact(*row)
    for person in (SUB, VIS):
        staging.issue_to_private_file(person)  # one native token, labelled by role; no publisher token
    staging.check_seal_and_commit_auth_once()


def config_pin(effective, selected_closed):
    # selected_closed comes from the independently reviewed r3 compiler, NOT
    # from effective. Byte equality excludes duplicate keys and auth-* seeds.
    require(effective == selected_closed + b'cache-duration: 168h\n')
    return hashlib.sha256(effective).hexdigest()


def fixture_binding(site, people, pins):
    """The controller measures these on the fenced target; never accept claims
    from a form, browser, or the candidate DB as their own reference."""
    uuid = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
    h = r'[a-f0-9]{64}'
    require(re.fullmatch(uuid, site) and set(people) == {SUB, VIS} and set(pins) == {
        'compiledBundle', 'policy', 'effectiveRoutePair', 'nativeTLS', 'config168h',
        'emptyCacheSnapshot', 'initialAuthSnapshot', 'publisherVerifier', 'installIntent'})
    require(all(re.fullmatch(h, v) for v in pins.values()))
    for login, p in people.items():
        require(set(p) == {'login', 'sub', 'groups', 'mail', 'firstUse', 'personalToken'} and
                p['login'] == {SUB: 'ntfyreader', VIS: 'ntfyvisitor'}[login] and
                re.fullmatch(uuid, p['sub']) and p['groups'] == ['ntfyweb'] and
                p['mail'] == p['login'] + '@p0.home.arpa' and
                all(re.fullmatch(h, p[k]) for k in ('firstUse', 'personalToken')))
    require(all(people[SUB][k] != people[VIS][k] for k in ('sub', 'firstUse', 'personalToken')))
    return digest(['r3-ntfy-NTFY1-model', site, people, pins])


def db_schema(db):
    require(db.execute('PRAGMA quick_check').fetchall() == [('ok',)])
    return digest([list(db.execute('SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name')),
                   list(db.execute('SELECT * FROM schemaVersion ORDER BY id'))])


def auth_projection(db):
    """Over a fenced read-only SQLite snapshot (including committed WAL).
    No joins which could hide orphan grants. Commit the opaque native token
    column without assuming how ntfy encodes it. Self-readback is ALSO needed.
    """
    require(not db.execute('PRAGMA foreign_key_check').fetchall())
    cur = db.execute('SELECT * FROM user ORDER BY id')
    fields = [c[0] for c in cur.description]
    users = [dict(zip(fields, row)) for row in cur]
    require(sorted(u['user'] for u in users) == sorted(('*', *USERS)))
    by_id = {u['id']: u['user'] for u in users}
    require(len(by_id) == 4 and by_id.get('u_everyone') == '*')
    for u in users:
        require(u['role'] == ('anonymous' if u['user'] == '*' else 'user') and
                u['tier_id'] is None and u['deleted'] is None and u['provisioned'] == 0)
        if u['user'] != '*':
            require(bool(u['pass']))
        for k in ('stats_messages', 'stats_emails', 'stats_calls'):
            u.pop(k, None)
    require(len({u['pass'] for u in users if u['user'] != '*'}) == 3)
    access = list(db.execute('SELECT user_id,topic,read,write,owner_user_id,provisioned FROM user_access ORDER BY user_id,topic'))
    require(all(r[0] in by_id and r[4:] == (None, 0) for r in access))
    require(sorted((by_id[k], t, r, w) for k,t,r,w,_,_ in access) == sorted(ACL))
    tokens = list(db.execute('SELECT user_id,token,label,expires,provisioned FROM user_token ORDER BY user_id,token'))
    require(len(tokens) == 2 and len({t[1] for t in tokens}) == 2 and
            all(t[0] in by_id and t[1] and t[2:] == (by_id[t[0]], 0, 0) for t in tokens) and
            {by_id[t[0]] for t in tokens} == {SUB, VIS})
    # Other native sign-in channels must not introduce an alternate identity.
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    for t in ('user_magic_link', 'user_email', 'user_phone', 'tier'):
        if t in tables:
            require(not db.execute('SELECT 1 FROM ' + t + ' LIMIT 1').fetchone())
    return digest([db_schema(db), users, access, tokens])


def original(binding, auth, cache, schema_pins):
    """Pin BEFORE the one POST. Independent release supplies the schema pins;
    outer admission supplies the authenticated site/roster/config/file custody.
    A private controller retains the returned commitment outside the guest.
    """
    require((db_schema(auth), db_schema(cache)) == schema_pins)
    require(not cache.execute('SELECT 1 FROM messages LIMIT 1').fetchone())
    require(not cache.execute("SELECT 1 FROM sqlite_sequence WHERE name='messages' AND seq != 0").fetchone())
    return digest(['p0-ntfy-original-v1', binding, schema_pins, auth_projection(auth), 'initially-empty'])


def recovered(binding, auth, cache, schema_pins, original_pin, oracle, now):
    """Verification only: receives no constructor, publisher grant or UPDATE path.
    The original_pin and oracle must be independently admitted INSTALL records.
    """
    require((db_schema(auth), db_schema(cache)) == schema_pins and
            digest(['p0-ntfy-original-v1', binding, schema_pins, auth_projection(auth), 'initially-empty']) == original_pin)
    rows = cache.execute('SELECT mid,event,topic,message,time,expires,published FROM messages LIMIT 2').fetchall()
    require(len(rows) == 1 and rows[0] == (*oracle, 1))
    mid,event,topic,body,start,end = oracle
    require(re.fullmatch('[A-Za-z0-9]{12}', mid) and event == 'message' and topic == TOPIC and
            re.fullmatch(r'Private handover notice \[ntfy-[a-f0-9]{32}\]', body) and start <= now < end and end-start == WEEK)

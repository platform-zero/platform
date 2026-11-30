"""Internal ERP phase for the existing v2 owner/relay, not a dispatch CLI.

Inputs are from the admitted ORIGINAL site projection and protected host pipes,
not URLs, cookie jars, administrative credentials or self-authored result paths.
"""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
from urllib.parse import quote

COMPANY = 'Wattle Creek Workshop'
DEFAULTS = {'company_name': COMPANY, 'company_abbr': 'WCW', 'country': 'Australia', 'currency': 'AUD',
            'timezone': 'Australia/Sydney', 'language': 'English', 'domain': 'Services',
            'chart_of_accounts': 'Standard', 'fy_start_date': '2026-01-01', 'fy_end_date': '2026-12-31',
            'setup_demo': 0, 'enable_telemetry': 0}
HOSTS = {'auth.p0.home.arpa': 'identity', 'keycloak-auth.p0.home.arpa': 'caddy', 'erp.p0.home.arpa': 'caddy'}
GROUPS = {'operator': ['operators', 'users'], 'restricted': ['erp-web']}
PHASES = ('install', 'reboot', 'restore')
HEX = r'[a-f0-9]{64}'
UUID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
NAME = r'Workshop customer [a-f0-9]{24}'
STAMP = r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?'


def need(value):
    if not value:
        raise ValueError('ERP original fixture refused')


def match(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value, re.ASCII) is not None


def raw(o):
    return json.dumps(o, separators=(',', ':'), sort_keys=True, allow_nan=False).encode('ascii')


def digest(b):
    return sha256(b).hexdigest()


def binding(p):
    need(set(p) == {'siteId', 'policySha256', 'imageSha256', 'company', 'actors'} and p['company'] == COMPANY and
         match(UUID, p['siteId']) and all(match(HEX, p[k]) for k in ('imageSha256', 'policySha256')) and set(p['actors']) == set(GROUPS))
    rows = []
    for role, groups in GROUPS.items():
        a = p['actors'][role]
        need(set(a) == {'login', 'email', 'subject'} and match(r'[a-z][a-z0-9]{2,23}', a['login']) and
             a['login'] not in {'admin','administrator','root','guest','system','default','support','rssobserver','p0verify','true','false','null','yes','off'} and
             match(UUID, a['subject']) and a['email'] == a['login'] + ('@p0.invalid' if role == 'operator' else '@p0.home.arpa'))
        rows.append([role, a['login'], a['email'], a['subject'], groups])
    need(rows[0][1] != rows[1][1] and rows[0][3] != rows[1][3])
    return digest(raw(['erp-desk-1', p['siteId'], p['policySha256'], p['imageSha256'], COMPANY, *rows]))


def check_policy(policy, p):
    bind = binding(p)
    need(isinstance(policy, bytes) and len(policy) <= 49152 and digest(policy) == p['policySha256'])
    a = p['actors']; head = policy.split(b'\n', 6)
    need(len(head) == 7 and head[:3] == [b'P0-COMMISSION-ERP1', ('owner-login='+a['operator']['login']).encode(),
         ('owner-email='+a['operator']['email']).encode()] and head[3] in (b'qbittorrent=accept-notice', b'qbittorrent=not-accepted') and
         head[4:6] == [b'owner-mail=private-delivery', ('erp-restricted='+a['restricted']['login']).encode()] and head[6].strip())
    return bind  # preserve operator-supplied policy bytes; do not accept any notice here


def setup_actor(p, expected, native_get):
    # Only the independent setup operator's read-only channel, never a method,
    # bearer, setup account or credential passed to Chromium. Operator chooses
    # their already-authorized identity, not an identity created by this case.
    need((expected == 'Administrator' or match(r'[a-z][\w.+-]{0,63}@[\w.-]{1,63}', expected)) and
         expected not in {x['email'] for x in p['actors'].values()} and
         native_get('/api/method/frappe.auth.get_logged_user')['message'] == expected)
    if expected != 'Administrator':
        user = native_get('/api/resource/User/' + quote(expected, safe=''))['data']
        need(user.get('name') == expected and user.get('enabled') == 1 and user.get('user_type') == 'System User' and
             any(r.get('role') == 'System Manager' for r in user.get('roles', [])))
    return digest(expected.encode())


def begin_operator_setup(identity, records, p, policy, expected, native_get):
    """Before the separately authorized human setup step. An uncertain write
    consumes the attempt; do not provide an automatic setup/retry operation.
    """
    with identity.fixture(records) as fd:
        bind = check_policy(policy, p)
        need(records.name == 'erpnext' and not os.listdir(fd))
        actor = setup_actor(p, expected, native_get)
        need(native_get('/api/resource/Company?limit_page_length=1')['data'] == [])
        return identity.save(identity.browser_helper(), records, fd, 'setup.intent.json',
                             {'binding': bind, 'defaults': DEFAULTS, 'setupActorSha256': actor})


def finish_operator_setup(identity, records, p, policy, expected, native_get, intent_pin):
    # No setup wizard, password, legal acknowledgement or mutation here. Read
    # the original company after the separate human operation, before Desk.
    with identity.fixture(records) as fd:
        bind = check_policy(policy, p)
        need(records.name == 'erpnext' and os.listdir(fd) == ['setup.intent.json'])
        data = identity.private(fd, 'setup.intent.json'); need(digest(data) == intent_pin)
        actor = setup_actor(p, expected, native_get)
        need(identity.read_json(data) == {'binding':bind, 'defaults':DEFAULTS, 'setupActorSha256':actor})
        need(native_get('/api/resource/Company?limit_page_length=2')['data'] == [{'name':COMPANY}])
        doc = native_get('/api/resource/Company/Wattle%20Creek%20Workshop')['data']
        need(all(doc.get(k) == v for k,v in {'doctype':'Company','owner':expected,'name':COMPANY,'company_name':COMPANY,
             'country':DEFAULTS['country'],'default_currency':DEFAULTS['currency'],'abbr':DEFAULTS['company_abbr']}.items()) and match(STAMP, doc.get('creation')))
        return identity.save(identity.browser_helper(), records, fd, 'setup.company.json',
            {'binding':bind, 'sourceIntent':intent_pin, 'companyCreated':doc['creation']})


def operator_witness(identity, records, projection_bytes, policy, expected, session, *, intent_pin=None):
    """Operator-side only. Supply the immutable ERP1 request + policy and the
    legitimate setup user's existing authenticated HTTPS session (requests API)
    on a trusted route to THIS site. No login, wizard, account creation or cookie
    import in the browser lane. Before and after the human operation, in order.
    """
    need(0 < len(projection_bytes) <= 2048 and session.trust_env is False and session.verify not in (False, None) and
         (session.verify is True or isinstance(session.verify, str) and Path(session.verify).is_absolute()))
    p = identity.read_json(projection_bytes); check_policy(policy,p)
    origin = 'https://erp.p0.home.arpa'
    def native_get(path):
        need(path in {'/api/method/frappe.auth.get_logged_user', '/api/resource/User/'+quote(expected,safe=''),
                      '/api/resource/Company?limit_page_length=1', '/api/resource/Company?limit_page_length=2',
                      '/api/resource/Company/'+quote(COMPANY,safe='')})
        with session.get(origin+path, allow_redirects=False, timeout=10, stream=True, headers={'Accept':'application/json'}) as r:
            need(r.status_code == 200 and r.url == origin+path and not r.history and
                 r.headers.get('Content-Type','').split(';')[0] == 'application/json')
            data = r.raw.read(65537, decode_content=True); need(0 < len(data) <= 65536)
            return identity.read_json(data)
    if intent_pin is None:
        return begin_operator_setup(identity,records,p,policy,expected,native_get)
    need(match(HEX,intent_pin))
    return finish_operator_setup(identity,records,p,policy,expected,native_get,intent_pin)


def check_oracle(o, bind):
    need(set(o) == {'binding','companyCreated','customerId','customerCreated','customerName'} and o['binding'] == bind and
         match(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}', o['customerId']) and match(NAME, o['customerName']) and
         all(match(STAMP, o[k]) for k in ('companyCreated','customerCreated')))


def check_chain(read, phase, pin, custody, created, author):
    """Re-read original linked private bytes under the case directory lease.
    The latest pin must come from the transport owner, not this directory.
    """
    need(phase in PHASES and match(HEX, pin))
    b = read(phase+'.json'); need(digest(b) == pin)
    r = json.loads(b); need(raw(r) == b and set(r) == {'phase','custody','intent','previous','oracle','enrolled'} and
        r['phase'] == phase and r['custody'] == custody and set(r['enrolled']) == set(GROUPS))
    intent = read(phase+'.intent.json'); before = r['previous']
    need(digest(intent) == r['intent'] and intent == raw({'phase':phase,'custody':custody,'previous':before}))
    o = r['oracle']; check_oracle(o, custody['binding']); need(o['companyCreated'] == created)
    if phase == 'install':
        need(before is None and read('customer.intent.json') == raw({'binding':custody['binding'], 'name':o['customerName'],
             'author':author, 'company':COMPANY}))
        for role in GROUPS:
            for action in ('temporary','replacement','enroll-totp','redeem-mail','erp-password'):
                need(read(role+'-'+action+'.intent.json') == raw({'binding':custody['binding'],'role':role,'action':action}))
    else:
        pred = check_chain(read, PHASES[PHASES.index(phase)-1], before, custody, created, author)
        need(o == pred['oracle'] and r['enrolled'] == pred['enrolled'])
    for role in GROUPS:
        need(digest(read(role+'-enrolled.json')) == r['enrolled'][role])
    return r


def exchange(pipe, *, phase, p, setup_created, original, credentials, save, open_box, helper):
    """One message per allowed grant. No credential/URL/body in stage errors."""
    first = phase == 'install'; need(phase in PHASES and first == (original is None) == (open_box is not None))
    bind = binding(p)
    if not first:
        check_oracle(original, bind)
    need(match(STAMP, setup_created) and (first or original['companyCreated'] == setup_created))
    pipe.send({'phase': phase, 'projection': p, 'setupCreated': setup_created, 'original': original})
    name = None
    for role in GROUPS:
        actor = p['actors'][role]
        c = credentials[role]
        with ExitStack() as stack:
            link = stack.enter_context(open_box(actor, c['mail'])) if first else None
            seen = set()
            for _ in range(5 if first else 3):
                msg = pipe.receive(timeout=150); action = msg.get('action')
                need(set(msg) == ({'role','action','seed'} if action == 'enroll-totp' else {'role','action'}) and
                     msg['role'] == role and action not in seen)
                if first:
                    allowed = [('temporary',), ('replacement','enroll-totp'), ('replacement','enroll-totp'), ('redeem-mail',), ('erp-password',)]
                else:
                    allowed = [('returning',), ('original-otp',), ('erp-password',)]
                need(action in allowed[len(seen)])
                seen.add(action)
                if first:
                    save(role+'-'+action+'.intent.json', {'binding': bind, 'role': role, 'action': action})
                if action == 'redeem-mail':
                    value = link()
                elif action == 'enroll-totp':
                    seed = msg['seed']; need(match(r'[A-Z2-7]{16,128}', seed) and seed not in [v.get('seed') for v in credentials.values()])
                    c['seed'] = seed
                    save(role+'-enrolled.json', {'binding': bind, 'password': c['replacement'], 'seed': seed})
                    value = helper.totp(seed, 'sha256')
                elif action == 'original-otp':
                    time.sleep(31 - time.time() % 30); value = helper.totp(c['seed'], 'sha256')
                else:
                    value = c[{'returning':'replacement', 'erp-password':'native'}.get(action, action)]
                pipe.send({'value': value})
        if first and role == 'operator':
            msg = pipe.receive(timeout=150); name = msg.get('saveCustomer'); need(set(msg) == {'saveCustomer'} and match(NAME, name))
            save('customer.intent.json', {'binding': bind, 'name': name, 'author': actor['email'], 'company': COMPANY})
            pipe.send({'armed': True})
    msg = pipe.receive(timeout=150); need(set(msg) == {'oracle'}); o = msg['oracle']; check_oracle(o, bind)
    need(o['companyCreated'] == setup_created and (o['customerName'] == name if first else o == original))
    return o


def phase_worker(identity, relay, mail, *, records, phase, p, policy, endpoints, roots, mail_pin, actor_inputs,
                previous, setup_pin, chromium, chromium_pin, module):
    """Called inside the v2 leased transport only; previous is the independently
    retained prior phase digest. No host controller or portable guest fallback.
    """
    try:
        need(records.name == 'erpnext' and phase in PHASES and set(endpoints) == set(HOSTS) and set(actor_inputs) == set(GROUPS))
        first = phase == 'install'; bind = check_policy(policy, p)
        need(set(roots) == set(HOSTS.values()) | ({'mail'} if first else set()) and (match(HEX, mail_pin) if first else mail_pin is None))
        for host, authority in HOSTS.items():
            ep = endpoints[host]; need(set(ep) == {'authority','caSha256','leafDerSha256'} and ep['authority'] == authority and
                ep['caSha256'] == digest(roots[authority]) and match(HEX, ep['leafDerSha256']))
        creds = {r:dict(c) for r,c in actor_inputs.items()}
        for c in creds.values():
            need(set(c) == ({'temporary','mail','native'} if first else {'native'}) and all(match(HEX,v) for v in c.values()))
            if first: c['replacement'] = secrets.token_hex(32)
        values = [v for c in creds.values() for v in c.values()]; need(len(set(values)) == len(values))
        identity.bind_namespace(); relay.admit_browser(chromium, chromium_pin, module); helper = identity.browser_helper()
        with identity.fixture(records) as fd:
            def save(name, o): return identity.save(helper, records, fd, name, o)
            def read(name): return identity.private(fd, name)
            setup_raw = read('setup.company.json'); need(digest(setup_raw) == setup_pin)
            setup = identity.read_json(setup_raw)
            need(set(setup) == {'binding','sourceIntent','companyCreated'} and setup['binding'] == bind and
                 match(STAMP,setup['companyCreated']) and digest(read('setup.intent.json')) == setup['sourceIntent'])
            original = None
            custody = {'binding':bind, 'originalCompany':setup_pin, 'endpoints':digest(raw(endpoints)),
                       'nativePins':{r:digest(c['native'].encode()) for r,c in creds.items()}}
            if first:
                need(previous is None and set(os.listdir(fd)) == {'setup.intent.json','setup.company.json'})
            else:
                pred = PHASES[PHASES.index(phase)-1]
                observed = check_chain(read, pred, previous, custody, setup['companyCreated'], p['actors']['operator']['email'])
                original = observed['oracle']
                for role,c in creds.items():
                    b = read(role+'-enrolled.json'); need(digest(b) == observed['enrolled'][role]); enrolled = identity.read_json(b)
                    need(enrolled['binding'] == bind and match(HEX,enrolled['password']) and match(r'[A-Z2-7]{16,128}',enrolled['seed']))
                    c.update(replacement=enrolled['password'], seed=enrolled['seed'])
            intent = save(phase+'.intent.json', {'phase':phase,'custody':custody,'previous':previous})
            from contextlib import contextmanager
            @contextmanager
            def box(actor, password):
                with mail._inbox(roots['mail'], mail_pin.encode(), password.encode(), actor['login']+'@p0.home.arpa') as client:
                    yield lambda: mail._await_link(client, 90, lambda body: mail._verification_link(body,actor['subject'],actor['email'],'p0v3-edge'))
            script = Path(__file__).with_name('guest_erpnext_driver.cjs')
            with tempfile.TemporaryDirectory(prefix='p0erp-') as tmp, identity.isolated_environment(Path(tmp)) as dbs:
                trust = relay.relay_trust(identity, Path(tmp), endpoints, {n:roots[n] for n in set(HOSTS.values())})
                identity.issuer_discovery(trust['identity'][1]); identity.empty_nss(dbs)
                with relay.driver(identity, script, module, chromium, 'untrusted') as pipe:
                    need(pipe.receive(timeout=90) == {'untrusted':['https://'+h for h in HOSTS]})
                for ca,_ in trust.values():
                    for db in dbs: identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
                with relay.driver(identity, script, module, chromium, 'journey') as pipe:
                    oracle = exchange(pipe, phase=phase, p=p, setup_created=setup['companyCreated'], original=original, credentials=creds, save=save,
                                      open_box=box if first else None, helper=helper)
            enrolled = {r:digest(read(r+'-enrolled.json')) for r in GROUPS}
            result_pin = save(phase+'.json', {'phase':phase,'custody':custody,'intent':intent,'previous':previous,'oracle':oracle,'enrolled':enrolled})
            checked = check_chain(read,phase,result_pin,custody,setup['companyCreated'],p['actors']['operator']['email'])
            return result_pin, digest(raw(checked['oracle']))
    except (Exception, KeyboardInterrupt):
        raise ValueError('ERP Desk phase refused; retain original intents; no replay') from None

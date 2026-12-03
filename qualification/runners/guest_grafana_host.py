"""Grafana-only v2 private driver exchange; no CLI, transport selection or phase receipt.

Caller owns the admitted fresh-site/restore lease, pinned guest relay, source pin,
exact selected modules and protected site projection. No listener or browser launch here.
"""
from contextlib import ExitStack
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import tempfile
import re
import secrets
import time

ROLES = ('maintainer', 'viewer')
ENROLL = ('temporary-password', 'change-password', 'enroll-totp', 'redeem-mail')
LOGIN = ('enrolled-password', 'original-otp', 'native-password')


def need(ok):
    if not ok:
        raise ValueError('Grafana private exchange refused')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii'))


def hex32(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def actor_binding(site, actors):
    uuid = r'[a-f0-9]{8}-[a-f0-9]{4}(?:-[a-f0-9]{4}){2}-[a-f0-9]{12}'
    need(re.fullmatch(uuid, site) and set(actors) == set(ROLES))
    for a in actors.values():
        need(set(a) == {'login', 'email', 'subject', 'nativeId', 'orgId', 'nativePasswordSha256'} and
             re.fullmatch(r'[a-z][a-z0-9]{2,23}', a['login']) and a['login'] not in {'root','admin','administrator','labowner','p0verify'} and a['email'] == a['login']+'@p0.home.arpa' and
             re.fullmatch(uuid, a['subject']) and hex32(a['nativePasswordSha256']) and
             all(type(a[k]) is int and 0 < a[k] < 2**53 for k in ('orgId', 'nativeId')))
    need(actors['viewer']['orgId'] == actors['maintainer']['orgId'] and
         all(len({a[k] for a in actors.values()}) == 2 for k in ('login','email','subject','nativeId','nativePasswordSha256')))
    return pin(['p0-grafana-local-history-v1', site, actors])


def check_oracle(o, binding):
    need(set(o) == {'binding','dashboardOrigin','uid','id','datasourceId','dashboardSha256','issuerPins','history'} and
         o['dashboardOrigin'] == 'editor-api' and o['binding'] == binding and
         o['uid'] == 'local-'+binding[:16] and all(type(o[k]) is int and 0 < o[k] < 2**53 for k in ('id','datasourceId')) and hex32(o['dashboardSha256']) and
         set(o['issuerPins']) == set(ROLES) and all(hex32(v) for v in o['issuerPins'].values()) and len(set(o['issuerPins'].values())) == 2)
    h = o['history']; need(set(h) == {'at','value','scrape'} and type(h['at']) is int and 10**9 <= h['at'] < 10**10 and
                           h['at'] % 60 == 0 and all(re.fullmatch(r'[1-9]\d{9}(?:\.\d{1,9})?',h[k],re.ASCII) for k in ('value','scrape')))
    need(Decimal(h['value']) <= Decimal(h['scrape']) <= h['at'] and h['at'] - Decimal(h['scrape']) <= 60)


def sequence(phase):
    need(phase in ('install','reboot','restore'))
    # Only the two required-action forms may occur in either order.
    first = [[(r, {'temporary-password'}), (r, {'change-password','enroll-totp'}),
              (r, {'change-password','enroll-totp'}), (r, {'redeem-mail'})] for r in ROLES] if phase == 'install' else []
    return [item for group in first for item in group] + [(r,{op}) for r in ROLES for op in LOGIN]


def exchange(*, identity, mail, pipe, phase, root, site, actors, native, projection_pin, predecessor, initial=None, source_pin=None):
    """initial: install-only protected issuer/mail inputs, never available on recovery.
    source_pin: independent INSTALL-private bundle sha from the admitted v2 owner.
    Returns a private commitment, not an appliance result or authorization to run.
    """
    try:
        return _exchange(identity, mail, pipe, phase, root, site, actors, native, initial, source_pin, projection_pin, predecessor)
    except Exception:
        raise ValueError('Grafana private phase uncertain; no replay') from None


def _exchange(identity, mail, pipe, phase, root, site, actors, native, initial, source_pin, projection_pin, predecessor):
    need(hex32(projection_pin))
    first = phase == 'install'
    steps = sequence(phase)
    binding = actor_binding(site, actors)
    need(set(native) == set(ROLES) and all(hex32(native[r]) and sha(native[r].encode()) == actors[r]['nativePasswordSha256'] for r in ROLES))
    if first:
        need(source_pin is None and set(initial) == {'mailCA','mailCASha256','mailLeafSha256','people'} and
             sha(initial['mailCA']) == initial['mailCASha256'] and hex32(initial['mailLeafSha256']) and set(initial['people']) == set(ROLES))
        inputs = list(native.values())
        for r in ROLES:
            c = initial['people'][r]; need(set(c) == {'temporary','mailPassword'} and all(hex32(v) for v in c.values())); inputs.extend(c.values())
        need(len(set(inputs)) == len(inputs))
    else:
        need(initial is None and hex32(source_pin))
    with identity.fixture(root) as fd, ExitStack() as stack:
        helper = identity.browser_helper()
        def save(name, record): return identity.save(helper, root, fd, name, record)
        def read(name): return identity.read_json(identity.private(fd, name))
        original = None
        if not first:
            raw = identity.private(fd, 'grafana-source.private'); need(sha(raw) == source_pin)
            held = identity.read_json(raw); original = held['oracle']; check_oracle(original,binding); need(original['history'] == predecessor)
            need(held['projectionSha256'] == projection_pin and held['binding'] == original['binding'] == binding and
                 set(held['credentialPins']) == set(ROLES))
        secrets_for = {r:{} for r in ROLES}
        for r in ROLES:
            if not first:
                data = {k: read(f'grafana-{r}-{k}.private') for k in ('password','seed')}
                need(pin(data) == held['credentialPins'][r] and hex32(data['password']) and
                     re.fullmatch(identity.SEED, data['seed']) and sha(data['password'].encode()) == original['issuerPins'][r]); secrets_for[r] = data
        anchor = save(f'grafana-{phase}-host.intent', {'binding':binding,'projectionSha256':projection_pin,'original':source_pin,'phase':phase})
        pipe.send({'phase':phase,'site':site,'actors':actors,'original':original,'originalPin':pin(original) if original else None,
                   'journalRoot':str(root) if first else None, 'predecessor':predecessor})
        seen = set(); boxes = {}; otp_step = {}
        for r, allowed in steps:
            msg = pipe.receive(timeout=120); op = msg.get('grant')
            need(op in allowed and msg.get('role') == r and (r,op) not in seen and
                 set(msg) == ({'role','grant','seed'} if op == 'enroll-totp' else {'role','grant'})); seen.add((r,op))
            if first and op in ENROLL:
                need(identity.private(fd,'grafana-enroll-'+r+'.intent') == f'p0-grafana-install-v1\nenroll-{r}\n{binding}\n'.encode())
                save(f'grafana-{r}-{op}.intent', {'anchor':anchor,'role':r,'action':op})
            a = actors[r]; data = secrets_for[r]
            if op == 'temporary-password':
                c = initial['people'][r]; boxes[r] = stack.enter_context(mail._inbox(initial['mailCA'],initial['mailLeafSha256'].encode(),
                                                                                      c['mailPassword'].encode(),a['email']))
                value = c['temporary']
            elif op == 'change-password':
                value = secrets.token_hex(32); need(value not in inputs); inputs.append(value)
                save(f'grafana-{r}-password.private',value); data['password'] = value
            elif op in ('enroll-totp','original-otp'):
                if op == 'enroll-totp':
                    seed = msg['seed']; need(re.fullmatch(identity.SEED, seed) and all(s.get('seed') != seed for s in secrets_for.values()))
                    save(f'grafana-{r}-seed.private',seed); data['seed'] = seed
                # Never submit the enrollment code again on the immediate content login.
                now = time.time(); step = int(now)//30
                if now % 30 >= 24 or step == otp_step.get(r): time.sleep(31 - now % 30)
                otp_step[r] = int(time.time())//30; value = helper.totp(data['seed'], 'sha256')
            elif op == 'redeem-mail':
                value = mail._await_link(boxes.pop(r), 90, lambda raw: mail._verification_link(raw,a['subject'],a['email'],'p0v3-edge'))
            elif op == 'enrolled-password': value = data['password']
            else: need(op == 'native-password'); value = native[r]
            pipe.send({'value':value})
        packet = pipe.receive(timeout=180); need(set(packet) == {'oracle'}); current = packet['oracle']
        check_oracle(current,binding)
        need(current['history'] == predecessor and current['issuerPins'] == {r:sha(secrets_for[r]['password'].encode()) for r in ROLES} and
             (first or pin(current) == pin(original)))
        if first:
            return save('grafana-source.private', {'binding':binding,'projectionSha256':projection_pin,'oracle':current,'credentialPins':{r:pin(secrets_for[r]) for r in ROLES}})
        return source_pin


def guest_phase(*, identity, relay, mail, projection, projection_pin, authorities, module, elf, elf_sha,
                phase, root, native, predecessor, initial=None, source_pin=None):
    """For the existing v2 worker *after* durable intent, independent site pin and lease.
    No manifest admission, arbitrary hosts, new TLS exception or VM transport here.
    """
    try:
        need(pin(projection) == projection_pin and set(projection) == {'choice','site','actors','policySha256','bundleSha256','endpoints','mail'} and
             projection['choice'] == 'fresh-private-grafana-roster-v1' and all(hex32(projection[k]) for k in ('policySha256','bundleSha256')))
        actor_binding(projection['site'], projection['actors']); sequence(phase)
        hosts = {'auth.p0.home.arpa':'identity','keycloak-auth.p0.home.arpa':'caddy','grafana.p0.home.arpa':'caddy'}
        eps = projection['endpoints']; need(set(eps) == set(hosts) and set(authorities) == set(hosts.values()))
        for h, ca in hosts.items():
            need(set(eps[h]) == {'authority','caSha256','leafDerSha256'} and eps[h]['authority'] == ca and
                 eps[h]['caSha256'] == sha(authorities[ca]) and hex32(eps[h]['leafDerSha256']))
        need(set(projection['mail']) == {'mailCASha256','mailLeafSha256'} and all(hex32(v) for v in projection['mail'].values()))
        need((source_pin is None and all(initial[k] == v for k,v in projection['mail'].items())) if phase == 'install'
             else initial is None and hex32(source_pin))
        identity.bind_namespace(); relay.admit_browser(elf, elf_sha, module)
        script = Path(__file__).with_name('guest_grafana_driver.cjs')
        with tempfile.TemporaryDirectory(prefix='p0-grafana-',dir='/tmp') as temp:
            with identity.isolated_environment(Path(temp)) as dbs:
                trusts = relay.relay_trust(identity, Path(temp), eps, authorities)
                identity.issuer_discovery(trusts['identity'][1]); identity.empty_nss(dbs)
                with relay.driver(identity, script, module, elf, 'untrusted') as pipe:
                    need(pipe.receive(timeout=90) == {'untrusted':['https://'+h for h in hosts]})
                for ca, _ in trusts.values():
                    for db in dbs: identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
                with relay.driver(identity, script, module, elf, 'journey') as pipe:
                    result = exchange(identity=identity,mail=mail,pipe=pipe,phase=phase,root=root,site=projection['site'],actors=projection['actors'],
                                      native=native,projection_pin=projection_pin,predecessor=predecessor,initial=initial,source_pin=source_pin)
                return result
    except Exception:
        raise ValueError('Grafana private guest handoff refused; no replay') from None

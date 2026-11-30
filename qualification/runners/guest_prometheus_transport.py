"""Service body for the existing host relay, not a guest controller. No CLI, replay or alternate endpoints."""
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
import json
import re
import tempfile
import time

# Literal mounted r2 config: self-scrapes only, no rule_files. Never derive this
# expected digest from the guest's own report or a browser response.
CONFIG = '3d0c70e81be5abcb9c1c3b6f057bde17318eb3c73b2ac0ee1a10d3535d6ef68d'
HOSTS = {'auth.p0.home.arpa': 'identity', 'keycloak-auth.p0.home.arpa': 'caddy', 'prometheus.p0.home.arpa': 'caddy'}


def exchange(pipe, packet, acknowledge, grant):
    """Private, bounded IPC; host spends the intent *before* granting first-use material."""
    def need(ok):
        if not ok:
            raise ValueError('Prometheus private exchange refused')
    first = packet['phase'] == 'first-use'
    need(first == callable(acknowledge))
    pipe.send(packet)
    for role in ('operator','excluded'):
        enroll = first and role == 'excluded'
        seen = set()
        for i in range(4 if enroll else 2):
            msg = pipe.receive(timeout=150)
            if enroll:
                action = msg.get('intent')
                need(msg == {'role': role, 'intent': action, 'phaseIntent': packet['phaseIntent']} and
                     action in ({'temporary-password'}, {'change-password','enroll-totp'}, {'change-password','enroll-totp'}, {'redeem-mail'})[i] and action not in seen)
                seen.add(action)
                pipe.send({'value': acknowledge(role, action, packet['phaseIntent'])})
                msg = pipe.receive(timeout=120)
            else:
                action = ('enrolled-password','original-otp')[i]
            need(set(msg) == ({'role','grant','seed'} if action == 'enroll-totp' else {'role','grant'}) and
                 msg['role'] == role and msg['grant'] == action)
            pipe.send({'value': grant(role, action, msg.get('seed'))})
    return pipe.receive(timeout=150)


def observe(core, packet, acknowledge, *, identity, search, relay, mail, owner_fd, projection, roots,
            browser, browser_sha, module, records, initial=None):
    """Called in the admitted namespace with pinned modules + independently checked original guest projection.
    initial: excluded's fresh-only two independent site handoffs + host-chosen replacement. No human/visitor inputs from Node.
    """
    try:
        return _observe(core, packet, acknowledge, identity, search, relay, mail, owner_fd, projection,
                        roots, browser, browser_sha, module, records, initial)
    except (Exception, KeyboardInterrupt):
        raise ValueError('Prometheus phase incomplete; retain intents, no replay') from None


def _observe(core, packet, acknowledge, identity, search, relay, mail, owner_fd, p, roots, browser, browser_sha, module, records, initial):
    need = core.need
    phase = packet['phase']; first = phase == 'first-use'
    # Never pass the Case, its root, or its stopped-source lease into this namespace.
    need(phase in core.PHASES and core.hexpin(packet['phaseIntent']) and core.hexpin(p['policySha256']) and p['policySha256'] == packet['policySha256'] and
         set(p) == {'site','policySha256','configSha256','actors','endpoints','mail'} and p['configSha256'] == CONFIG and p['site'] == packet['site'] and p['actors'] == packet['actors'] and
         set(p['endpoints']) == set(HOSTS) and set(roots) == ({'identity','caddy','mail'} if first else {'identity','caddy'}))
    for host, authority in HOSTS.items():
        ep = p['endpoints'][host]
        need(set(ep) == {'authority','caSha256','leafDerSha256'} and ep['authority'] == authority and
             ep['caSha256'] == identity.sha(roots[authority]) and core.hexpin(ep['leafDerSha256']))
    need(set(p['mail']) == {'caSha256','leafDerSha256'} and all(core.hexpin(v) for v in p['mail'].values()))
    site, ca = identity.site_inputs(owner_fd)
    owner = p['actors']['operator']
    need(owner == {'login': site['ownerLogin'], 'email': site['ownerEmail'], 'subject': site['subject']} and ca == roots['identity'])
    anchor, passwd, seed = search.original_owner(identity, owner_fd, site, enrolled=True)
    mi = identity.private(owner_fd, 'owner-mail.intent.json'); mr = identity.private(owner_fd, 'owner-mail.result.json')
    need(identity.read_json(mi) == {'firstUseIntentSha256': anchor, 'ownerSubject': owner['subject'],
        'leafSha256': p['mail']['leafDerSha256'], 'caSha256': p['mail']['caSha256'], 'action': 'receive-and-redeem-once'} and
        identity.read_json(mr) == {'intentSha256': identity.sha(mi), 'sameSubjectNativeAccountReturn': True, 'ownerInboxVerificationRedeemed': True})
    # Pin original private custody as well as the predecessor/result, not just the asserted roster.
    owner_pin = core.pin([anchor, identity.sha(mr), identity.sha(identity.private(owner_fd,'enrolled-totp.json')),
                          identity.sha(identity.private(owner_fd,'replacement.txt'))])
    if first:
        need(set(initial) == {'temporary','replacement','mailbox'} and all(core.hexpin(v) for v in initial.values()) and
             len(set(initial.values()) | {passwd}) == 4 and mail is not None)
    else:
        need(initial is None and mail is None)
    trust_pin = sha256(json.dumps(p, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
    helper = identity.browser_helper(); script = Path(__file__).with_name('guest_prometheus_driver.cjs')
    need(packet['trustPin'] == trust_pin and packet['ownerEnrollmentPin'] == owner_pin and
         records.name == 'prometheus-custody' and records.is_absolute() and records.resolve() == records)
    def run(packet, ack):
        if first:
            records.mkdir(mode=0o700, exist_ok=False)
            records.chmod(0o700)  # clear an inherited setgid bit before opening custody
        identity.bind_namespace(); relay.admit_browser(browser, browser_sha, module)
        with identity.fixture(records) as fd, tempfile.TemporaryDirectory(prefix='p0metrics-') as tmp:
            excluded = None; saved = packet['excludedCustodyPin']
            if first: need(saved is None)
            else:
                record = identity.private(fd,'excluded-enrolled.json'); need(identity.sha(record) == saved)
                excluded = identity.read_json(record)
                need(set(excluded) == {'installIntent','subject','password','seed'} and excluded['installIntent'] == packet['original']['installIntent'] and
                     excluded['subject'] == p['actors']['excluded']['subject'] and
                     core.hexpin(excluded['password']) and excluded['password'] != passwd and excluded['seed'] != seed and re.fullmatch(identity.SEED, excluded['seed']))
            with identity.isolated_environment(Path(tmp)) as dbs:
                trusts = relay.relay_trust(identity, Path(tmp), p['endpoints'], {k: roots[k] for k in ('identity','caddy')})
                identity.issuer_discovery(trusts['identity'][1]); identity.empty_nss(dbs)
                with relay.driver(identity, script, module, browser, 'untrusted') as pipe:
                    need(pipe.receive(timeout=90) == {'untrusted':'three-private-origins'})
                for ca_path, _ in trusts.values():
                    for db in dbs:
                        identity.local_command('/usr/bin/certutil', '-A', '-d', f'sql:{db}', '-n', ca_path.stem, '-t', 'C,,', '-i', ca_path)
                box = core.excluded_mail(mail, phase, p['actors']['excluded'], ca=roots['mail'], ca_sha=p['mail']['caSha256'],
                    leaf_sha=p['mail']['leafDerSha256'], password=initial['mailbox'].encode('ascii')) if first else nullcontext()
                with box as link, relay.driver(identity, script, module, browser, 'journey') as pipe:
                    def grant(role, action, new_seed):
                        nonlocal saved
                        if action == 'temporary-password': return initial['temporary']
                        if action == 'change-password': return initial['replacement']
                        if action == 'redeem-mail': return link()
                        if action == 'enroll-totp':
                            need(re.fullmatch(identity.SEED, new_seed) and new_seed != seed)
                            saved = identity.save(helper, records, fd, 'excluded-enrolled.json',
                                {'installIntent':packet['phaseIntent'], 'subject':p['actors']['excluded']['subject'],
                                 'password':initial['replacement'], 'seed':new_seed})
                            return helper.totp(new_seed, 'sha256')
                        if action == 'enrolled-password': return passwd if role=='operator' else excluded['password']
                        need(action == 'original-otp'); time.sleep(31 - time.time() % 30)
                        return helper.totp(seed if role=='operator' else excluded['seed'], 'sha256')
                    result = exchange(pipe, packet, ack, grant)
                need(set(result) == {'oracle','oraclePin'} and core.hexpin(saved))
                return dict(result, excludedCustodyPin=saved)  # relay.driver checked child exit and EOF
    return run(packet, acknowledge)

"""Private host pre-file phase for the fresh V4 case only; not a CLI or receipt.

The pinned controller supplies the independently admitted original projection,
selected helper modules, custody and exclusive loopback relay. No browser-
supplied mailbox, subject, client, URL or native password commitment.
"""
from contextlib import contextmanager, nullcontext
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time

ROLES = ('owner', 'reader', 'outsider')
GROUPS = {'owner': ['operators', 'users'], 'reader': ['files-web'], 'outsider': ['files-web']}
HOSTS = {'auth.p0.home.arpa': 'identity', 'keycloak-auth.p0.home.arpa': 'caddy', 'files.p0.home.arpa': 'seafile'}
ACTIONS = ('temporary-password', 'change-password', 'enroll-totp', 'redeem-mail')
PHASES = ('install', 'reboot', 'restore')
HEX = r'[a-f0-9]{64}'
UUID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'


def need(ok):
    if not ok:
        raise ValueError('seafile-identity-refused')


class WitnessStopped(ValueError):
    """Only a fixed diagnostic label may cross the browser boundary."""


def receive(pipe, timeout):
    try:
        msg = pipe.receive(timeout=timeout)
    except Exception:
        # EOF, timeout, or a malformed child packet. Never expose parser text.
        raise WitnessStopped('seafile-driver-reply-unavailable') from None
    if set(msg) == {'failureStage'}:
        stage = msg['failureStage']
        if match(r'seafile-(?:driver-refused|identity-(?:mail-(?:session-(?:absent|unbound)|link|not-requested|no-response|issuer-response|confirmation-required|continuation|callback|return|chain)|gateway|account)|admission|(?:owner|reader|anonymous|outsider)-(?:session|gateway|profile(?:-body|-binding|-render|-reply|-close)?)|create|upload(?:-ticket-reply|-ticket-binding|-transfer|-ack|-render|-listing)?|sharing(?:-row|-dialog|-tab|-list|-empty|-search|-recipient|-permission|-submit|-acl)?|owner-read|reader-read|outsider-denial)', stage):
            raise WitnessStopped(stage)
        need(False)
    return msg


def bounded(operation):
    @wraps(operation)
    def guarded(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except WitnessStopped:
            raise
        except (Exception, KeyboardInterrupt):
            # A TLS/IMAP/parser error is not printable evidence. Retain all intents.
            raise ValueError('seafile-' + operation.__name__ + '-refused-no-replay') from None
    return guarded


def match(expr, value):
    return isinstance(value, str) and re.fullmatch(expr, value) is not None


def raw(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def projection(p):
    need(set(p) == {'site', 'policySha256', 'bundleSha256', 'actors', 'groups', 'endpoints', 'mail', 'nativeCredentialSha256'} and
         match(UUID, p['site']) and all(match(HEX, p[k]) for k in ('policySha256', 'bundleSha256')) and
         set(p['actors']) == set(ROLES) and p['groups'] == GROUPS and set(p['endpoints']) == set(HOSTS))
    native = p['nativeCredentialSha256']
    need(set(native) == set(ROLES) and all(match(HEX, v) for v in native.values()) and len(set(native.values())) == 3)
    rows = []
    for role in ROLES:
        a = p['actors'][role]
        need(set(a) == {'subject', 'login', 'email'} and match(UUID, a['subject']) and match(r'[a-z][a-z0-9]{2,23}', a['login']) and
             a['login'] not in {'admin','administrator','root','guest','system','default','support','rssobserver','true','false','null','yes','off','p0verify'} and
             a['email'] == a['login'] + ('@p0.invalid' if role == 'owner' else '@p0.home.arpa'))
        rows.append([role, a['login'], a['email'], a['subject'], GROUPS[role]])
    need(all(len({r[k] for r in rows}) == 3 for k in (1, 2, 3)))
    for host, authority in HOSTS.items():
        ep = p['endpoints'][host]
        need(set(ep) == {'authority', 'caSha256', 'leafDerSha256'} and ep['authority'] == authority and
             all(match(HEX, ep[k]) for k in ('caSha256', 'leafDerSha256')))
    need(set(p['mail']) == {'caSha256', 'leafDerSha256'} and all(match(HEX, v) for v in p['mail'].values()))
    # Same tuple encoding as actorPin, independent of input object key order.
    return sha(raw(['p0-seafile-roster-v1', p['site'], *rows]))


class FirstUseMail:
    """Bound V4 caller for the original private delivery primitives.
    Legacy inbox/await_link remain owner/Wiki only. No URI/client parameters.
    """
    def __init__(self, core, p):
        projection(p)
        need(all(callable(getattr(core, k, None)) for k in ('_inbox', '_await_link', '_verification_link')))
        self.core = core
        self.roster = {a['login']+'@p0.home.arpa': (a['subject'], a['email']) for a in p['actors'].values()}
        self.pins = p['mail']

    @contextmanager
    def seafile_inbox(self, ca, pin, password, *, mailbox):
        need(mailbox in self.roster and sha(ca) == self.pins['caSha256'] and pin == self.pins['leafDerSha256'].encode('ascii'))
        with self.core._inbox(ca, pin, password, mailbox) as imap:
            subject, recipient = self.roster[mailbox]
            # Only the consumer of this exact open, initially empty mailbox can
            # request its one message. Never accept a new subject, recipient or client.
            spent = False
            def link():
                nonlocal spent
                need(not spent)
                spent = True
                return self.core._await_link(imap, 90, lambda msg: self.core._verification_link(
                    msg, subject, recipient, 'p0v3-edge'))
            try:
                yield link
            finally:
                spent = True


def install_inputs(credentials):
    need(isinstance(credentials, dict) and set(credentials) == set(ROLES))
    values = []
    for role in ROLES:
        c = credentials[role]
        need(set(c) == {'temporary', 'replacement', 'mailPassword'} and all(match(HEX, v) for v in c.values()))
        values.extend(c.values())
    need(len(set(values)) == 9)


def userinfo(identity, trust, actor, bearer):
    need(match(r'[A-Za-z0-9_.-]{16,32768}', bearer))
    # readback() hardcodes labowner. Use its pinned HTTPS primitive and unique
    # JSON parser, not an edited login constant, decoded JWT, or account REST.
    status, body = identity.native_get(trust, identity.USERINFO, bearer)
    need(status == 200)
    info = identity.read_json(body)
    need(isinstance(info, dict) and info.get('email_verified') is True and all(info.get(k) == actor[v] for k, v in
         [('sub', 'subject'), ('email', 'email'), ('preferred_username', 'login')]))
    status, body = identity.native_get(trust, identity.USERINFO)
    need(status in (401, 403) and all(v.encode('ascii') not in body for v in actor.values()))


def intent(p, phase, install_pin, reboot_pin):
    need(phase in PHASES and (install_pin is None if phase == 'install' else match(HEX, install_pin)) and
         (match(HEX, reboot_pin) if phase == 'restore' else reboot_pin is None))
    return {'schema': 'p0-seafile-issuer-v1', 'phase': phase, 'projectionSha256': sha(raw(p)),
            'actorPin': projection(p), 'installResultSha256': install_pin, 'rebootResultSha256': reboot_pin}


def action_record(install_intent, role, action):
    return {'installIntentSha256': install_intent, 'role': role, 'action': action}


def actor_witness(start, role, credential_pin):
    # Binds both observations to this actor in this phase and the linked
    # original projection. No bearer, claim body, header, link or identity in evidence.
    return {'intentSha256': sha(raw(start)), 'role': role, 'credentialSha256': credential_pin,
            'client': 'p0v3-edge-state-s256', 'gateway': 'original-subject-login-email-groups',
            'issuer': 'independent-account-console-s256-userinfo-and-anonymous-denial',
            'signin': 'password-change-totp-enrollment-mail-redemption' if start['phase'] == 'install' else 'original-password-totp'}


def result(start, witnesses):
    return {'intentSha256': sha(raw(start)), 'actorWitnessPins': witnesses}


def check(identity, fd, p, phase, pin, install_pin=None, reboot_pin=None):
    """Re-read original bytes. The pin comes from the independent controller, never this directory."""
    need(match(HEX, pin))
    start = intent(p, phase, install_pin, reboot_pin)
    if phase == 'reboot':
        check(identity, fd, p, 'install', install_pin)
    if phase == 'restore':
        check(identity, fd, p, 'reboot', reboot_pin, install_pin)
    need(identity.private(fd, phase + '.intent.json') == raw(start))
    first = intent(p, 'install', None, None)
    anchor = sha(raw(first))
    creds, pins = {}, {}
    for role in ROLES:
        for action in ACTIONS:
            need(identity.private(fd, role+'-'+action+'.intent.json') == raw(action_record(anchor, role, action)))
        data = identity.private(fd, role+'-enrolled.json')
        c = identity.read_json(data)
        need(set(c) == {'installIntentSha256', 'role', 'seed', 'password'} and c['role'] == role and
             c['installIntentSha256'] == anchor and match(HEX, c['password']) and match(identity.SEED, c['seed']))
        creds[role] = c
        witness = identity.private(fd, phase+'-'+role+'.witness.json')
        need(witness == raw(actor_witness(start, role, sha(data))))
        pins[role] = sha(witness)
    need(all(len({c[k] for c in creds.values()}) == 3 for k in ('password', 'seed')))
    observed = identity.private(fd, phase + '.result.json')
    need(sha(observed) == pin and observed == raw(result(start, pins)))
    return creds


def exchange(pipe, phase, role, p, binding, *, save, anchor, credentials, helper, receive_mail, used_seeds):
    first = phase == 'install'
    need(first == (receive_mail is not None) and first == (save is not None))
    pipe.send({'phase': phase, 'site': p['site'], 'role': role, 'actors': p['actors']})
    required = set(ACTIONS if first else ('enrolled-password', 'original-otp'))
    seen = set()
    cred_pin = None
    for _ in range(len(required)):
        msg = receive(pipe, 100)
        grant = msg.get('grant')
        need(grant in required and grant not in seen and msg['role'] == role and
             set(msg) == ({'role', 'grant', 'seed'} if grant == 'enroll-totp' else {'role', 'grant'}))
        if first:
            need((grant == 'temporary-password') == (len(seen) == 0) and (grant == 'redeem-mail') == (len(seen) == 3))
            save(role+'-'+grant+'.intent.json', action_record(anchor, role, grant))
        seen.add(grant)
        if grant == 'temporary-password':
            value = credentials['temporary']
        elif grant == 'change-password':
            value = credentials['replacement']
        elif grant == 'redeem-mail':
            try:
                value = receive_mail()  # read-only PEEK after fsynced intent
            except Exception:
                raise WitnessStopped('seafile-identity-mail-receive') from None
        elif grant == 'enroll-totp':
            seed = msg['seed']
            need(match(r'[A-Z2-7]{16,128}', seed) and seed not in used_seeds)
            used_seeds.add(seed)
            cred_pin = save(role+'-enrolled.json', {'role': role, 'installIntentSha256': anchor,
                            'seed': seed, 'password': credentials['replacement']})
            value = helper.totp(seed, 'sha256')
        elif grant == 'enrolled-password':
            need(len(seen) == 1)
            value = credentials['password']
        else:
            need(seen == required and grant == 'original-otp')
            time.sleep(31 - time.time() % 30)  # never reuse an accepted time step or retry
            value = helper.totp(credentials['seed'], 'sha256')
        pipe.send({'value': value})
    packet = receive(pipe, 120)
    if not (set(packet) == {'role', 'binding', 'bearer'} and packet['role'] == role and packet['binding'] == binding):
        raise WitnessStopped('seafile-identity-result-binding')
    return packet['bearer'], cred_pin


@bounded
def file_exchange(identity, pipe, *, records, file_records, phase, p, phase_pin, native, file_pin,
                  install_pin=None, reboot_pin=None):
    """Inside the pinned 'journey' driver after TLS and outer phase intent. Caller
    must also require successful driver exit/EOF before it publishes any result.
    No mailbox handle or first-use inputs in this broker, even on INSTALL.
    """
    need(phase in PHASES and (file_pin is None if phase == 'install' else match(HEX, file_pin)))
    need(set(native) == set(ROLES) and all(match(HEX, v) for v in native.values()))
    helper = identity.browser_helper()
    with identity.fixture(records) as fd, identity.fixture(file_records) as files_fd:
        custody = check(identity, fd, p, phase, phase_pin, install_pin, reboot_pin)
        need(len(set(native.values()) | {c['password'] for c in custody.values()}) == 6 and
             {r: sha(v.encode('ascii')) for r, v in native.items()} == p['nativeCredentialSha256'])
        if phase != 'install':
            need(sha(identity.private(files_fd, 'seafile-source.json')) == file_pin)
        # Independent of content writes: even the first native login must not be
        # repeated if the browser or its response channel is lost in any phase.
        identity.save(helper, records, fd, phase+'.file-login.intent.json',
                      {'phase': phase, 'phasePin': phase_pin, 'originalFileSha256': file_pin})
        pipe.send({'phase': phase, 'site': p['site'], 'actors': p['actors'],
                   'sourcePin': file_pin, 'records': str(file_records)})
        for role in ROLES:
            for grant in ('enrolled-password', 'original-otp', 'seafile-password'):
                need(receive(pipe, 150) == {'role': role, 'grant': grant})
                if grant == 'original-otp':
                    time.sleep(31 - time.time() % 30)
                    value = helper.totp(custody[role]['seed'], 'sha256')
                else:
                    value = native[role] if grant == 'seafile-password' else custody[role]['password']
                pipe.send({'value': value})
        msg = receive(pipe, 150)
        pin = msg.get('fileOracleSha256')
        if not (match(HEX, pin) and (phase == 'install' or pin == file_pin) and msg == {'fileOracleSha256': pin,
                'gateway': 'original-subject-login-email-groups', 'reader': 'original-file-read-only',
                'outsider': 'signed-in-seahub-refusal', 'anonymous': 'untouched-gateway-login'}):
            raise WitnessStopped('seafile-file-ack')
        try:
            source = identity.private(files_fd, 'seafile-source.json')
            oracle = identity.read_json(source)
            need(sha(source) == pin and set(oracle) == {'binding', 'fileUuid', 'repo', 'sha256'} and
                 oracle['binding'] == projection(p) and match(HEX, oracle['sha256']) and
                 all(match(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', oracle[k]) for k in ('repo', 'fileUuid')))
        except Exception:
            raise WitnessStopped('seafile-file-oracle') from None
        return pin


@bounded
def run(identity, relay, *, records, p, roots, phase, module, browser, browser_sha, install_pin=None,
        reboot_pin=None, credentials=None, mail=None):
    """Called only inside admitted host isolation; one invocation per phase.

    roots: selected public PEM bytes keyed by HOSTS' authorities (+ mail only
    on INSTALL). mail is the reviewed host module with the factored
    primitives, not a URL supplier or a fallback to a shared/owner inbox. Keep all diagnostics bounded.
    """
    first = phase == 'install'
    start = intent(p, phase, install_pin, reboot_pin)
    need(set(roots) == set(HOSTS.values()) | ({'mail'} if first else set()))
    if first:
        install_inputs(credentials)
        need(not ({sha(v.encode('ascii')) for c in credentials.values() for v in c.values()} & set(p['nativeCredentialSha256'].values())))
        mail = FirstUseMail(mail, p)
        need(sha(roots['mail']) == p['mail']['caSha256'] and relay.PUBLIC_CA.fullmatch(roots['mail']))
    else:
        need(credentials is None and mail is None)
    script = Path(__file__).resolve().with_name('guest_seafile_driver.cjs')
    helper = identity.browser_helper()
    identity.bind_namespace()
    relay.admit_browser(browser, browser_sha, module)
    with identity.fixture(records) as fd:
        if phase == 'reboot':
            credentials = check(identity, fd, p, 'install', install_pin)
        if phase == 'restore':
            credentials = check(identity, fd, p, 'reboot', reboot_pin, install_pin)
        for later in PHASES[PHASES.index(phase):]:
            identity.absent(fd, later+'.intent.json', later+'.result.json', *(later+'-'+r+'.witness.json' for r in ROLES))
        if first:
            need(not os.listdir(fd))  # dedicated NEW identity records, not an adopted/partial fixture
        def save(name, payload):
            return identity.save(helper, records, fd, name, payload)
        anchor = save(phase+'.intent.json', start)  # exclusive + fsync(dir); never cleared or resumed
        pins, seeds = {}, set()
        with tempfile.TemporaryDirectory(prefix='p0sf-', dir='/tmp') as temp:
            root = Path(temp)
            with identity.isolated_environment(root) as dbs:
                trusts = relay.relay_trust(identity, root, p['endpoints'], {k: roots[k] for k in HOSTS.values()})
                trust = trusts['identity'][1]
                identity.issuer_discovery(trust)
                identity.empty_nss(dbs)
                with relay.driver(identity, script, module, browser, 'untrusted') as pipe:
                    need(pipe.receive(timeout=90) == {'untrusted': 'three-private-origins'})
                for ca, _ in trusts.values():
                    for db in dbs:
                        identity.local_command('/usr/bin/certutil', '-A', '-d', f'sql:{db}', '-n', ca.stem, '-t', 'C,,', '-i', ca)
                for role in ROLES:
                    a, c = p['actors'][role], credentials[role]
                    # Open an empty private INBOX *before* the login that triggers delivery.
                    box = mail.seafile_inbox(roots['mail'], p['mail']['leafDerSha256'].encode('ascii'),
                        c['mailPassword'].encode('ascii'), mailbox=a['login']+'@p0.home.arpa') if first else nullcontext()
                    stage = 'seafile-identity-session-open'
                    try:
                        with box as receive_mail, relay.driver(identity, script, module, browser, 'identity') as pipe:
                            stage = 'seafile-identity-grant-exchange'
                            bearer, pin = exchange(pipe, phase, role, p, start['actorPin'], helper=helper,
                                credentials=c, anchor=anchor, save=save if first else None, used_seeds=seeds,
                                receive_mail=receive_mail)
                            stage = 'seafile-identity-driver-exit'
                        stage = 'seafile-identity-userinfo'
                        userinfo(identity, trust, a, bearer)
                    except WitnessStopped:
                        raise
                    except Exception:
                        raise WitnessStopped(stage) from None
                    del bearer
                    cred = pin if first else sha(identity.private(fd, role+'-enrolled.json'))
                    pins[role] = save(phase+'-'+role+'.witness.json', actor_witness(start, role, cred))
        pin = save(phase+'.result.json', result(start, pins))
        check(identity, fd, p, phase, pin, install_pin, reboot_pin)
        return pin

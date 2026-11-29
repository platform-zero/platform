#!/usr/bin/python3
"""SearXNG guest browser witness; not an A12 qualification runner."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports')

import argparse
import json
import os
from pathlib import Path
import re
import resource
import sys
import tempfile
import time
from types import ModuleType

# The controller pins this exact sibling. Do not add the checkout to sys.path:
# that would let unrelated files shadow otherwise isolated stdlib imports.
relay_source = Path(__file__).with_name('guest_https_relay.py')
relay = ModuleType('guest_https_relay')
exec(compile(relay_source.read_bytes(), str(relay_source), 'exec'), relay.__dict__)
HEX, need = relay.HEX, relay.need

AUTH, EDGE, APP = ('auth.p0.home.arpa', 'keycloak-auth.p0.home.arpa', 'websearch.p0.home.arpa')
HOSTS = {AUTH: 'identity', EDGE: 'caddy', APP: 'caddy'}
PHASES = ('install', 'reboot', 'restore')
ROWS = [['Otter astronomy', 'https://example.invalid/fixture/stars'],
        ['Otter habitat', 'https://example.invalid/fixture/otter']]
STATUSES = (400, 403, 404)
QCLIENT = 'not-established'
JS_STAGES = {'launch', 'untrusted', 'edge-login', 'edge-otp', 'edge-callback', 'edge-callback-http-500', 'edge-callback-refused',
             'edge-return-unavailable', 'edge-return-forbidden', 'edge-otp-no-redirect', 'ui-search',
             'csv-get-refusal', 'csv-post-refusal', 'edge-session-readback', 'issuer-sso', 'anonymous-search'}


def record(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def original_owner(identity, fd, site, *, enrolled):
    identity.absent(fd, 'initial.txt', 'first-use.failure-stage')
    raw = identity.private(fd, 'first-use.intent.json')
    # Both predecessor contracts are exact; the transport enforces its selected mode.
    intent = identity.intent_for(site, 'first-use',
                                 identity.read_json(raw).get('accountUiReadback') is True)
    digest = identity.sha(raw)
    need(raw == record(intent) and identity.private(fd, 'first-use.result.json') ==
         record(identity.result_for(intent, digest)))
    if not enrolled:
        return digest, None, None
    totp = identity.read_json(identity.private(fd, 'enrolled-totp.json'))
    password = identity.private(fd, 'replacement.txt').decode('ascii')
    need(set(totp) == {'seed', 'firstUseIntentSha256'} and totp['firstUseIntentSha256'] == digest and
         re.fullmatch(identity.SEED, totp['seed']) and re.fullmatch(identity.HEX + '\n', password))
    return digest, password[:-1], totp['seed']


def inputs(identity, fd, owner_fd, *, enrolled=False):
    site, identity_ca = identity.site_inputs(owner_fd)
    first_use, password, seed = original_owner(identity, owner_fd, site, enrolled=enrolled)
    ca = identity.private(fd, 'caddy-ca.pem')
    projection_raw = identity.private(fd, 'relay-origins.json')
    projection = identity.read_json(projection_raw)
    need(set(projection) == {'schemaVersion', 'siteId', 'policySha256', 'subject', 'endpoints'} and
         type(projection['schemaVersion']) is int and projection['schemaVersion'] == 1 and
         re.fullmatch(identity.UUID, projection['siteId']) and HEX.fullmatch(projection['policySha256']) and
         projection['subject'] == site['subject'] and set(projection['endpoints']) == set(HOSTS))
    roots = {'identity': identity_ca, 'caddy': ca}
    for host, authority in HOSTS.items():
        p = projection['endpoints'][host]
        need(set(p) == {'authority', 'caSha256', 'leafDerSha256'} and p['authority'] == authority and
             p['caSha256'] == identity.sha(roots[authority]) and HEX.fullmatch(p['leafDerSha256']))
    binding = {'siteId': projection['siteId'], 'subject': site['subject'],
               'originsSha256': identity.sha(projection_raw), 'ownerFirstUseIntentSha256': first_use}
    return site, projection['endpoints'], roots, binding, password, seed


def intent_for(phase, binding, source):
    return {'schemaVersion': 1, 'case': 'searxng/WEB/BROWSER', 'phase': phase,
            **binding, 'sourceOracleSha256': source, 'historicalQClientBinding': QCLIENT}


def oracle_for(identity, intent_sha, rows):
    # Keep the canonical title/href pairs in memory; persist only their digest.
    return {'schemaVersion': 1, 'sourceIntentSha256': intent_sha, 'resultCount': len(rows),
            'originalResultsSha256': identity.sha(record(rows))}


def result_for(intent, intent_sha, oracle_sha, csv_get, csv_post):
    need(type(csv_get) is int and csv_get in STATUSES and type(csv_post) is int and csv_post in STATUSES)
    return {**intent, 'intentSha256': intent_sha, 'observedOracleSha256': oracle_sha,
            'guestJourney': 'pass', 'evidence': 'native-chromium-private-https',
            'csvGetStatus': csv_get, 'csvPostStatus': csv_post,
            'anonymousSearch': 'gateway-login-required', 'identity': 'original-owner-password-totp-and-issuer-userinfo'}


def validate(identity, fd, phase, binding, source_raw=None):
    """Independent structured admission, not the subprocess exit code."""
    identity.absent(fd, phase + '.failure-stage')
    raw = identity.private(fd, phase + '.intent.json')
    source = None if phase == 'install' else identity.sha(source_raw)
    intent = intent_for(phase, binding, source)
    need(raw == record(intent))
    digest = identity.sha(raw)
    oracle_raw = identity.private(fd, 'source-oracle.json') if phase == 'install' else source_raw
    if phase == 'install':
        need(oracle_raw == record(oracle_for(identity, digest, ROWS)))
    raw = identity.private(fd, phase + '.result.json')
    result = identity.read_json(raw)
    need(raw == record(result_for(intent, digest, identity.sha(oracle_raw), result['csvGetStatus'], result['csvPostStatus'])))
    return oracle_raw


def checked(identity, fd, phase, binding):
    source = validate(identity, fd, 'install', binding)
    if phase != 'install':
        validate(identity, fd, 'reboot', binding, source)
    if phase == 'restore':
        validate(identity, fd, 'restore', binding, source)


def rows_from(packet):
    rows = packet['rows']
    need(type(rows) is list and len(rows) == 2 and all(type(row) is list and len(row) == 2 and
         all(type(value) is str for value in row) for row in rows))
    rows = sorted(rows)
    need(rows == ROWS)
    return rows


def wait_new_totp_step():
    # The preceding Keycloak witness may have used the current time step.
    # No retry or reuse of an OTP that may have been accepted.
    time.sleep(31 - time.time() % 30)


def execute(args, identity, fd, owner_fd, stage):
    site, endpoints, authorities, binding, password, seed = inputs(identity, fd, owner_fd, enrolled=True)
    phase = args.phase
    identity.absent(fd, *(phase + suffix for suffix in ('.intent.json', '.result.json', '.failure-stage')))
    if phase == 'install':
        identity.absent(fd, 'source-oracle.json', 'reboot.intent.json', 'restore.intent.json')
        source = None
    else:
        source = validate(identity, fd, 'install', binding)
        if phase == 'restore':
            validate(identity, fd, 'reboot', binding, source)
        else:
            identity.absent(fd, 'restore.intent.json')
    intent = intent_for(phase, binding, identity.sha(source) if source is not None else None)
    helper = identity.browser_helper()
    stage[0] = 'admission'
    identity.bind_namespace()
    relay.admit_browser(args.chromium, args.chromium_sha256, args.playwright_module)
    stage[0] = 'intent'
    digest = identity.save(helper, args.records, fd, phase + '.intent.json', intent)
    with tempfile.TemporaryDirectory(prefix='p0s-', dir='/tmp') as temp:
        root = Path(temp)
        with identity.isolated_environment(root) as databases:
            stage[0] = 'tls-pins-and-discovery'
            authorities = relay.relay_trust(identity, root, endpoints, authorities)
            trust = authorities['identity'][1]
            identity.issuer_discovery(trust)
            identity.empty_nss(databases)
            script = Path(__file__).resolve().with_suffix('.cjs')
            stage[0] = 'untrusted-chromium'
            with relay.driver(identity, script, args.playwright_module, args.chromium, 'untrusted') as pipe:
                need(pipe.receive(timeout=85) == {'untrusted': ['https://' + h for h in HOSTS]})
            for ca_path, _ in authorities.values():
                # The stock helper's install_ca has a single fixed NSS nickname.
                for db in databases:
                    identity.local_command('/usr/bin/certutil', '-A', '-d', f'sql:{db}', '-n', ca_path.stem,
                                           '-t', 'C,,', '-i', ca_path)
            stage[0] = 'fresh-owner-login'
            wait_new_totp_step()
            with relay.driver(identity, script, args.playwright_module, args.chromium, 'journey') as pipe:
                pipe.send({'username': identity.LOGIN, 'password': password})
                def receive(seconds):
                    payload = pipe.receive(timeout=seconds)
                    label = payload.get('failureStage')
                    if type(label) is str and label in JS_STAGES:
                        stage[0] = label
                        need(False)
                    return payload
                need(receive(65) == {'otpPrompt': True})
                stage[0] = 'totp-and-browser-journey'
                if time.time() % 30 >= 24:
                    wait_new_totp_step()
                pipe.send({'otp': helper.totp(seed, 'sha256')})
                packet = receive(185)
                need(set(packet) == {'rows', 'csvGetStatus', 'csvPostStatus', 'bearer'})
            stage[0] = 'original-owner-userinfo'
            identity.readback(trust, site, packet.pop('bearer'))
            stage[0] = 'original-search-oracle'
            rows = rows_from(packet)
            if source is None:
                oracle = oracle_for(identity, digest, rows)
            else:
                oracle = identity.read_json(source)
                need(identity.sha(record(rows)) == oracle['originalResultsSha256'])
            result = result_for(intent, digest, identity.sha(record(oracle)), packet['csvGetStatus'], packet['csvPostStatus'])
    stage[0] = 'result'
    if source is None:
        identity.save(helper, args.records, fd, 'source-oracle.json', oracle)
    identity.save(helper, args.records, fd, phase + '.result.json', result)
    checked(identity, fd, phase, binding)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'Invalid guest SearXNG arguments; see --help.\n')


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('operation', choices=('run', 'check'))
    parser.add_argument('--phase', required=True, choices=PHASES)
    for name in ('records', 'fixture', 'keycloak-helper', 'chromium', 'playwright-module'):
        parser.add_argument('--' + name, type=Path, required=name not in ('chromium', 'playwright-module'))
    parser.add_argument('--keycloak-helper-sha256', required=True)
    parser.add_argument('--chromium-sha256')
    args = parser.parse_args()
    os.umask(0o077)
    stage = ['custody']
    diagnostic = os.dup(2)
    try:
        with open(os.devnull, 'wb') as quiet:
            os.dup2(quiet.fileno(), 1)
            os.dup2(quiet.fileno(), 2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        identity = relay.load_identity(args.keycloak_helper, args.keycloak_helper_sha256)
        with identity.fixture(args.fixture) as owner_fd, identity.fixture(args.records) as fd:
            if args.operation == 'check':
                _, _, _, binding, _, _ = inputs(identity, fd, owner_fd)
                checked(identity, fd, args.phase, binding)
            else:
                try:
                    execute(args, identity, fd, owner_fd, stage)
                except (Exception, KeyboardInterrupt):
                    name = args.phase + '.failure-stage'
                    # Never modify a prior attempt or serialize raw diagnostics.
                    try:
                        identity.absent(fd, args.phase + '.result.json')
                        out = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=fd)
                        with os.fdopen(out, 'wb') as stream:
                            stream.write((stage[0] + '\n').encode('ascii'))
                            stream.flush()
                            os.fsync(stream.fileno())
                        os.fsync(fd)
                    except (OSError, RuntimeError):
                        pass
                    raise
        return 0
    except (Exception, KeyboardInterrupt):
        os.write(diagnostic, f'Guest SearXNG refused at {stage[0]}; retain any intent; no replay.\n'.encode())
        return 1
    finally:
        os.close(diagnostic)


if __name__ == '__main__':
    sys.exit(main())

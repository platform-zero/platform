"""Opt-in private fixture probe; never asserts the withdrawn legacy parity contract."""
import argparse
import base64
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import resource
import secrets
import ssl
import stat
import sys
import tempfile
import time
from urllib.parse import urlencode, urlsplit
from keykeeper_bao import (APP_RULES, AUTH, CALLBACK_API, CLIENT, GEN, GROUP, HASH, ISSUER, LIMIT, MOUNT,
                           ORIGIN, POLICY, RECIPE, ROLE, SESSION, SESSION_RULES, SESSION_TTL, UI_CALLBACK,
                           CLI_CALLBACK, Bao, Browser, child_env, cluster, encoded, exact_policy, forbidden_paths,
                           inspection_token, need, observed_actor, observed_auth, observed_group, observed_mount, owner_gate, pin,
                           principal_access, quiet, read, recovery_admission, save, sha, ui_login, uuid, verify_value)

MACHINE_AUTH = 'keykeeper-jwt'
MACHINE_CLIENT = 'keykeeper-bao-automation-example'
CONTROL_CLIENT = 'keykeeper-bao-authorization-control'
OBSERVER = 'qualification-bao-authorization-observer'
ASSIGNER = 'qualification-bao-membership-operator'
PROFILE = 'private-native-bao-principal-parity-fixture-v2'
RECORD = re.compile(r'demos/authorization-[a-f0-9]{24}')
ASSERTIONS = {'distinct-principals', 'capability-parity', 'authorization-denial'}
INSTALL_ASSERTIONS = {'native-membership-revocation'}
RESTORE_ASSERTIONS = {'restore-isolation', 'bootstrap-not-replayed', 'source-oracle-readback',
                      'original-actor-policy-readback'}
SOURCE_KEYS = {'schemaVersion', 'profile', 'generationId', 'sourceBundleSha256', 'clusterId', 'record',
               'valueSha256', 'actorPolicySha256', 'oidcEntityId', 'jwtEntityId', 'groupId'}


def strict_json(raw):
    def pairs(items):
        result = dict(items)
        need(len(result) == len(items))
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def digest(value):
    return sha(encoded(value))


def authorization_set(restore):
    return ASSERTIONS | (RESTORE_ASSERTIONS if restore else INSTALL_ASSERTIONS)


def admission(request):
    inv, cfg = request['invocation'], request['context']
    phase = inv['binding']['phase']
    generation = inv['binding']['generationId']
    restore = phase == 'RESTORE'
    old_keys = {'sourceInvocation', 'sourceObservation'} if restore else set()
    portable = 'portableSite' in inv['binding']
    if portable:
        from portable_site import request_site
        request_site(request)
        if request['url'] is not None:
            need(cfg['portableCaseUrl'] == ORIGIN)
            old_keys.add('portableCaseUrl')
    need(request['schemaVersion'] == 1 and inv['serviceId'] == 'human-agent-authorization' and
         inv['surface'] == 'HEADLESS' and inv['variant'] == 'NATIVE' and inv['journey'] == 'workflow' and
         (request['url'] == ORIGIN or (portable and request['url'] is None)) and
         phase in {'INSTALL', 'RESTORE'} and GEN.fullmatch(generation) and
         sorted(inv['requiredAssertions']) == sorted(authorization_set(restore)))
    need(set(cfg) == {'fixture', 'bundle', 'endpoint', 'browserTool'} | old_keys | ({'recovery'} if restore else set()))
    gate = owner_gate(request, restore)
    bundle = strict_json(pin(cfg['bundle']))
    need(bundle['request']['id'] == generation and not bundle.get('recoverySourceArchiveSha256'))
    specs = [m['spec'] for m in bundle['members']]
    candidates = [s for s in specs if {'bao', 'keycloak'} <= {p['id'] for p in s['processes']}]
    need(len(candidates) == 1)
    spec = candidates[0]
    need(spec['name'] == generation + '-v2' and spec['fragmentBinding']['recipe'] == RECIPE and
         spec['fragmentBinding']['phase'] == phase and
         all(p['id'] not in {'keeper', 'keeper-trust-init'} for s in specs for p in s['processes']) and
         not spec.get('ingress') and not spec.get('nativeIngress') and 'ingress-egress' not in spec['networks'])
    fixture = strict_json(pin(cfg['fixture']))
    need(set(fixture) == {'schemaVersion', 'profile', 'generationId', 'bundleSha256', 'phase', 'oidc', 'jwt',
                          'control', 'identityEndpoint', 'observerToken', 'groupId'} | ({'assignmentToken'} if not restore else set()) and
         fixture['schemaVersion'] == 2 and fixture['profile'] == PROFILE and fixture['generationId'] == generation and
         fixture['bundleSha256'] == cfg['bundle']['sha256'] and fixture['phase'] == phase)
    need(set(fixture['oidc']) == {'subject', 'entityId', 'username', 'password', 'totp'} and
         set(fixture['jwt']) == {'subject', 'entityId', 'clientSecret'} and set(fixture['control']) == {'clientSecret'})
    for key in ('subject', 'entityId'):
        need(uuid(fixture['oidc'][key]) != uuid(fixture['jwt'][key]))
    uuid(fixture['groupId'])
    source = request['sourceOracle']
    if restore:
        need(set(source) == SOURCE_KEYS and source['schemaVersion'] == 2 and source['profile'] == PROFILE and
             GEN.fullmatch(source['generationId']) and source['generationId'] != generation and RECORD.fullmatch(source['record']) and
             source['groupId'] == fixture['groupId'] and source['oidcEntityId'] == fixture['oidc']['entityId'] and
             source['jwtEntityId'] == fixture['jwt']['entityId'] and re.fullmatch('[a-zA-Z0-9_-]{8,128}', source['clusterId']) and
             all(HASH.fullmatch(source[key]) for key in ('sourceBundleSha256', 'valueSha256', 'actorPolicySha256')))
        recovery_admission(request, bundle, gate)
        return fixture, source['record']
    need(source is None and not bundle.get('recoverySourceKopia'))
    return fixture, 'demos/authorization-' + sha(inv['invocationId'].encode())[:24]


def pinned_text(config):
    raw = pin(config).decode('ascii')
    value = raw.removesuffix('\n')
    need(re.fullmatch('[A-Za-z0-9._~-]{24,4096}', value))
    return value


def enrolled_actor(config):
    # Consume pinned bytes directly; do not re-open after verifying a digest.
    username, password = config['username'], pin(config['password']).decode().removesuffix('\n')
    otp = strict_json(pin(config['totp']))
    need(re.fullmatch('[A-Za-z0-9_.@-]{1,128}', username) and 12 <= len(password) <= 256 and
         '\n' not in password and '\r' not in password and set(otp) == {'seed', 'algorithm'} and
         re.fullmatch('[A-Z2-7]{16,128}', otp['seed']) and otp['algorithm'] in {'sha1', 'sha256'})
    return username, password, otp


def machine_jwt(config, client, secret, issuer=ISSUER):
    """Read-only credential exchange using a fixed, pinned Keycloak token endpoint."""
    need(client in {MACHINE_CLIENT, CONTROL_CLIENT} and set(config) == {'ca', 'leafSha256'} and
         HASH.fullmatch(config['leafSha256']))
    issuer = urlsplit(issuer)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cadata=pin(config['ca']).decode('ascii'))
    conn = http.client.HTTPSConnection(issuer.hostname, issuer.port or 443, context=tls, timeout=15)
    try:
        conn.connect()
        need(hmac.compare_digest(sha(conn.sock.getpeercert(binary_form=True)), config['leafSha256']))
        # Client secret is never in argv, the URL, or the result.
        basic = base64.b64encode(f'{client}:{secret}'.encode('ascii')).decode('ascii')
        conn.request('POST', issuer.path + '/protocol/openid-connect/token', urlencode({'grant_type': 'client_credentials'}),
                     {'Authorization': 'Basic ' + basic, 'Content-Type': 'application/x-www-form-urlencoded',
                      'Accept': 'application/json'})
        reply = conn.getresponse()
        raw = reply.read(LIMIT + 1)
        need(reply.status == 200 and len(raw) <= LIMIT)
        result = strict_json(raw)
        need(result['token_type'].lower() == 'bearer')
        return result['access_token']
    finally:
        conn.close()


def candidate_claims(jwt, client, now, issuer=ISSUER):
    """Shape checks only. Bao performs signature and bound-claim verification on login."""
    need(isinstance(jwt, str) and len(jwt) <= 16384 and re.fullmatch(r'[\w-]+\.[\w-]+\.[\w-]+', jwt, re.ASCII))
    def unpack(segment):
        return strict_json(base64.urlsafe_b64decode(segment + '=' * (-len(segment) % 4)))
    header, claims = map(unpack, jwt.split('.')[:2])
    need(header['alg'] == 'RS256' and claims['iss'] == issuer and claims['azp'] == client and
         claims['typ'] == 'Bearer' and claims['aud'] in (client, [client]) and
         type(claims['iat']) is int and type(claims['exp']) is int and
         claims['iat'] <= now < claims['exp'] and 0 < claims['exp'] - claims['iat'] <= 120)
    return uuid(claims['sub'])


def observer(api, token, group_id, members):
    inspection_token(api, token, OBSERVER)
    text = api.call('GET', '/v1/sys/policies/acl/' + OBSERVER, token)['data']['policy']
    exact_policy(text, observer_rules(group_id, members))
    oidc = observed_mount(api, token, AUTH, 'oidc')
    jwt = observed_mount(api, token, MACHINE_AUTH, 'jwt')
    need(oidc != jwt)
    return oidc, jwt


def data(record):
    return MOUNT + '/data/' + record


def observer_rules(group_id, members):
    return dict.fromkeys(('auth/token/lookup-self', 'sys/auth', 'identity/group/id/' + group_id,
                          *('identity/entity/id/' + entity for entity in members),
                          'auth/' + AUTH + '/config', 'auth/' + MACHINE_AUTH + '/config',
                          'auth/' + AUTH + '/role/' + ROLE, 'auth/' + MACHINE_AUTH + '/role/' + ROLE,
                          *('sys/policies/acl/' + p for p in (POLICY, SESSION, OBSERVER, ASSIGNER))), ['read'])


def group(api, observer_token, group_id, members):
    return observed_group(api, observer_token, group_id, members, exact=True)


def assignment_policy(group_id):
    return ('path "auth/token/lookup-self" { capabilities = ["read"] }\n'
            f'path "identity/group/id/{uuid(group_id)}" {{\n'
            ' capabilities = ["update"]\n'
            ' required_parameters = ["member_entity_ids"]\n'
            ' allowed_parameters = { "member_entity_ids" = [] }\n}\n')


def assignment_token(api, observer_token, token, group_id):
    inspection_token(api, token, ASSIGNER)
    text = api.call('GET', '/v1/sys/policies/acl/' + ASSIGNER, observer_token)['data']['policy']
    need(isinstance(text, str) and len(text) <= 4096 and
         re.sub(r'\s+', '', text) == re.sub(r'\s+', '', assignment_policy(group_id)))


def actual_denials(api, token, record, group_id, restore):
    for path in forbidden_paths(record) + ('auth/' + MACHINE_AUTH + '/role/' + ROLE, 'identity/group/id/' + group_id):
        api.call('GET', '/v1/' + path, token, expected=403)
    if not restore:
        spare = record + '-unused-' + secrets.token_hex(12)
        api.call('DELETE', '/v1/' + data(spare), token, expected=403)
        api.call('POST', '/v1/' + MOUNT + '/destroy/' + spare, token, {'versions': [1]}, expected=403)


def scoped_read(api, token, record, version):
    listing = api.call('LIST', '/v1/' + MOUNT + '/metadata/demos', token)['data']['keys']
    need(record.split('/')[1] in listing)
    metadata = api.call('GET', '/v1/' + MOUNT + '/metadata/' + record, token)['data']
    need(type(metadata['current_version']) is int and metadata['current_version'] == version)
    return sample(api, token, record, version)


def membership_controls(api, observer_token, assigner, group_id, actors, record, original_hash):
    """The only asymmetric states are explicit, temporary admin assignments on one fixture group."""
    full = {actor[1] for actor in actors}
    path = '/v1/identity/group/id/' + group_id
    def change(members):
        reply = api.call('POST', path, assigner, {'member_entity_ids': sorted(members)}, expected=(200, 204))
        if reply:
            need(reply['data']['id'] == group_id)
        group(api, observer_token, group_id, members)
    for (excluded, entity, login_path), (included, other, _) in (actors, tuple(reversed(actors))):
        group(api, observer_token, group_id, full)
        change({other})
        # Learn the native behavior on the existing sessions; never equate Keycloak logout with this change.
        principal_access(api, excluded, record, entity, login_path, False)
        api.call('GET', '/v1/' + data(record), excluded, expected=403)
        api.call('LIST', '/v1/' + MOUNT + '/metadata/demos', excluded, expected=403)
        api.call('POST', '/v1/' + data(record), excluded,
                 {'options': {'cas': 4}, 'data': {'value': secrets.token_hex(32)}}, expected=403)
        need(scoped_read(api, included, record, 4) == original_hash)
        # No finally-repair: a lost acknowledgement leaves a retained intent for owner reconciliation.
        change(full)
        principal_access(api, excluded, record, entity, login_path, True)
        need(scoped_read(api, excluded, record, 4) == original_hash)


def sample(api, token, path, version):
    doc = api.call('GET', '/v1/' + data(path), token)['data']
    value = doc['data']['value']
    need(re.fullmatch('[a-f0-9]{64}', value))
    verify_value(doc, value, version)
    return sha(value.encode())


def login_only(route, issuer=ISSUER):
    """Use native UI only for authentication; never give its pages KV write authority."""
    req = route.request
    parsed = urlsplit(req.url)
    issuer = urlsplit(issuer)
    auth_url = '/v1/auth/' + AUTH + '/oidc/auth_url'
    bao = urlsplit(ORIGIN)
    same_origin = (parsed.scheme, parsed.netloc)
    if req.method in {'GET', 'HEAD', 'OPTIONS', 'LIST'} or (req.method == 'POST' and (
        (same_origin == (bao.scheme, bao.netloc) and parsed.path == auth_url) or
        (same_origin == (issuer.scheme, issuer.netloc) and parsed.path == issuer.path + '/login-actions/authenticate')
    )):
        # Then enforce the shared browser origin allowlist, including for popup requests.
        route.fallback()
    else:
        route.abort()


def workflow(request, fixture, record, api, browser, issue=machine_jwt, login=ui_login, now=time.time):
    from functools import partial
    from portable_site import selected_issuer
    issuer = selected_issuer(request, ISSUER)
    if issue is machine_jwt:
        issue = partial(issue, issuer=issuer)
    if login is ui_login:
        login = partial(login, issuer=issuer)
    cfg = request['context']
    source = request['sourceOracle']
    restore = source is not None
    cluster_id = cluster(api)
    need(not restore or cluster_id == source['clusterId'])
    oidc_cfg, jwt_cfg = fixture['oidc'], fixture['jwt']
    oidc_actor = enrolled_actor(oidc_cfg)
    jwt_secret = pinned_text(jwt_cfg['clientSecret'])
    control_secret = pinned_text(fixture['control']['clientSecret'])
    observer_token = pinned_text(fixture['observerToken'])
    assigner = None if restore else pinned_text(fixture['assignmentToken'])
    authority = {jwt_secret, control_secret, observer_token, assigner}
    need(len(authority) == 4)
    group_id = fixture['groupId']
    members = {oidc_cfg['entityId'], jwt_cfg['entityId']}
    oidc_accessor, jwt_accessor = observer(api, observer_token, group_id, members)
    if assigner is not None:
        assignment_token(api, observer_token, assigner, group_id)

    def current_binding():
        assignment = group(api, observer_token, group_id, members)
        bindings = [observed_actor(api, observer_token, actor['entityId'], actor['subject'], accessor, [group_id], issuer)
                    for actor, accessor in ((oidc_cfg, oidc_accessor), (jwt_cfg, jwt_accessor))]
        need(all(bindings[0][k] != bindings[1][k] for k in bindings[0]))
        rules = {name: exact_policy(api.call('GET', '/v1/sys/policies/acl/' + name, observer_token)['data']['policy'], expected)
                 for name, expected in ((POLICY, APP_RULES), (SESSION, SESSION_RULES))}
        return digest({'assignment': assignment, 'principals': bindings, 'policies': rules,
                       'authentication': [observed_auth(api, observer_token, AUTH, 'oidc', CLIENT, issuer=issuer),
                                          observed_auth(api, observer_token, MACHINE_AUTH, 'jwt', MACHINE_CLIENT,
                                                        jwt_cfg['subject'], issuer=issuer)]})

    # Logins can materialize aliases. Require both original links and membership before either login.
    binding = current_binding()
    if restore:
        need(hmac.compare_digest(binding, source['actorPolicySha256']))
    with browser.page() as page:
        page.context.route('**/*', partial(login_only, issuer=issuer))
        oidc = login(page, oidc_actor)
        need(oidc and oidc not in authority)
        machine = None
        try:
            oidc_path = CALLBACK_API.removeprefix('/v1/')
            jwt_path = 'auth/' + MACHINE_AUTH + '/login'
            oidc_rights = principal_access(api, oidc, record, oidc_cfg['entityId'], oidc_path, True)
            negative = issue(fixture['identityEndpoint'], CONTROL_CLIENT, control_secret)
            need(candidate_claims(negative, CONTROL_CLIENT, int(now()), issuer) not in {oidc_cfg['subject'], jwt_cfg['subject']})
            rejection = api.call('POST', '/v1/' + jwt_path, body={'role': ROLE, 'jwt': negative}, expected=400)
            need(rejection.get('errors') and not rejection.get('auth'))
            jwt = issue(fixture['identityEndpoint'], MACHINE_CLIENT, jwt_secret)
            need(candidate_claims(jwt, MACHINE_CLIENT, int(now()), issuer) == jwt_cfg['subject'])
            wrong_role = api.call('POST', '/v1/auth/' + AUTH + '/login', body={'role': ROLE, 'jwt': jwt}, expected=400)
            need(wrong_role.get('errors') and not wrong_role.get('auth'))
            auth = api.call('POST', '/v1/' + jwt_path, body={'role': ROLE, 'jwt': jwt})['auth']
            proposed_token = auth['client_token']
            need(proposed_token and proposed_token not in authority | {oidc, jwt, negative})
            machine = proposed_token
            need(auth['entity_id'] == jwt_cfg['entityId'] and auth['token_type'] == 'service' and
                 type(auth['lease_duration']) is int and 0 < auth['lease_duration'] <= SESSION_TTL)
            jwt_rights = principal_access(api, machine, record, jwt_cfg['entityId'], jwt_path, True)
            need(oidc_rights == jwt_rights)
            actors = ((oidc, oidc_cfg['entityId'], oidc_path), (machine, jwt_cfg['entityId'], jwt_path))
            if not restore:
                # Both independently issued sessions update the same reviewed resource.
                for cas, token in enumerate((oidc, machine, oidc, machine)):
                    value = secrets.token_hex(32)
                    doc = api.call('POST', '/v1/' + data(record), token, {'options': {'cas': cas}, 'data': {'value': value}})
                    need(doc['data']['version'] == cas + 1 and sample(api, token, record, cas + 1) == sha(value.encode()))
                for token in (oidc, machine):
                    for options, message in (({'options': {'cas': 3}}, 'did not match'), ({}, 'required')):
                        denied = api.call('POST', '/v1/' + data(record), token, {'data': {'value': value}} | options, expected=400)
                        error = ' '.join(denied['errors']).lower()
                        need(('check-and-set' in error or 'cas' in error) and
                             (message in error or message == 'required' and 'must specify' in error))
            hashes = []
            api.call('GET', '/v1/' + data(record), expected=403)
            for token, _, _ in actors:
                actual_denials(api, token, record, group_id, restore)
                hashes.append(scoped_read(api, token, record, 4))
            need(hashes[0] == hashes[1])
            if restore:
                need(hmac.compare_digest(hashes[0], source['valueSha256']))
            else:
                membership_controls(api, observer_token, assigner, group_id, actors, record, hashes[0])
            need(current_binding() == binding and cluster(api) == cluster_id)
        finally:
            # No re-issue or membership repair after uncertainty; cleanup only these caller tokens.
            try:
                if machine is not None:
                    api.call('POST', '/v1/auth/token/revoke-self', machine, expected=204)
                    api.call('GET', '/v1/' + data(record), machine, expected=403)
            finally:
                api.call('POST', '/v1/auth/token/revoke-self', oidc, expected=204)
                api.call('GET', '/v1/' + data(record), oidc, expected=403)
    if restore:
        return source
    return {'schemaVersion': 2, 'profile': PROFILE, 'generationId': request['invocation']['binding']['generationId'],
            'sourceBundleSha256': cfg['bundle']['sha256'], 'clusterId': cluster_id, 'record': record,
            'valueSha256': hashes[0], 'actorPolicySha256': binding, 'groupId': group_id,
            'oidcEntityId': oidc_cfg['entityId'], 'jwtEntityId': jwt_cfg['entityId']}


def main(argv=None):
    need(__debug__)
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True, type=Path)
    parser.add_argument('--result', required=True, type=Path)
    args = parser.parse_args(argv)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    raw = read(args.request)
    request = strict_json(raw)
    root = Path(request['artifactDirectory'])
    need(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
         stat.S_IMODE(root.stat().st_mode) == 0o700 and args.result.parent == root and not args.result.exists())
    fixture, record = admission(request)
    invocation = request['invocation']['invocationId']
    intent = root / 'native-human-agent-intent.json'
    save(intent, {'invocationId': invocation, 'requestSha256': sha(raw)})
    fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    cfg = request['context']
    with quiet(), tempfile.TemporaryDirectory(prefix='bao-auth-fixture-', dir='/dev/shm') as home:
        os.environ.clear()
        os.environ.update(child_env(home))
        api = Bao(cfg['endpoint'])
        from playwright.sync_api import sync_playwright
        with sync_playwright() as driver:
            from portable_site import selected_issuer
            browser = Browser(driver, cfg['browserTool'], child_env(home), selected_issuer(request, ISSUER))
            try:
                oracle = workflow(request, fixture, record, api, browser)
            finally:
                browser.close()
    calls = [{**row, 'path': re.sub(r'/identity/entity/id/[^/]+$', '/identity/entity/id/<actor>', row['path'])}
             for row in api.calls]
    proof = root / 'native-human-agent-observations.json'
    save(proof, {'invocationId': invocation, 'profile': PROFILE, 'baoApi': calls})
    save(args.result, {'schemaVersion': 1, 'invocationId': invocation,
                       'assertions': dict.fromkeys(sorted(authorization_set(request['sourceOracle'] is not None)), True),
                       'oracle': oracle, 'artifacts': {path.name: sha(read(path)) for path in (intent, proof)}})

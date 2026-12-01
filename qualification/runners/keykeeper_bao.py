"""Native Bao workflow for the logical Keykeeper capability. No legacy client or token input."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import resource
import secrets
import select
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from d05_identity_common import read, save, encoded, sha, need

ORIGIN = 'https://bao:8200'
UI = ORIGIN + '/ui/'
from portable_site import selected_issuer

ISSUER = 'https://auth.datamancy.net/realms/p0v3'
AUTH_URL = ISSUER + '/protocol/openid-connect/auth'
MOUNT = 'keykeeper-team-example'
AUTH = 'keykeeper-oidc'
ROLE = 'principal'
POLICY = 'keykeeper-vault-member'
SESSION = 'keykeeper-session'
SESSION_TTL = 300
GROUP = 'keykeeper-vault-members'
KEYKEEPER_OBSERVER = 'qualification-bao-keykeeper-observer'
RECIPE = 'private-native-bao-principals-v2'
CLIENT = 'keykeeper-bao-human'
UI_CALLBACK = UI + 'vault/auth/' + AUTH + '/oidc/callback'
CLI_CALLBACK = 'http://127.0.0.1:8250/oidc/callback'
CALLBACK_API = '/v1/auth/' + AUTH + '/oidc/callback'
LIMIT = 1024 * 1024
HASH = re.compile('[a-f0-9]{64}')
GEN = re.compile('q-[a-f0-9]{12}')
PATH = re.compile(r'demos/acceptance-(?:cli|ui)-[a-f0-9]{24}')
RESTORE = {'restore-isolation', 'bootstrap-not-replayed', 'source-oracle-readback', 'original-grant-readback'}
COMMON = {'native-oidc-mfa', 'distinct-callers', 'scoped-kv-read'}
CLI_ASSERTIONS = COMMON | {'authorization-denial', 'native-cli-workflow'}
UI_ASSERTIONS = COMMON | {'browser-authorization-denial', 'browser-workflow'}


def assertions(surface, restore):
    return (CLI_ASSERTIONS if surface == 'HEADLESS' else UI_ASSERTIONS) | (
        RESTORE if restore else {'cas-conflict', 'kv-create-update'})


def private_json(path):
    return json.loads(read(path))


def pin(value):
    need(isinstance(value, dict) and set(value) == {'path', 'sha256'} and HASH.fullmatch(value['sha256']))
    raw = read(value['path'])
    need(hmac.compare_digest(sha(raw), value['sha256']))
    return raw


def tuple_url(url):
    obj = urlsplit(url)
    return obj.scheme, obj.netloc, obj.path


def check_authorization(url, callback, issuer=ISSUER):
    need(tuple_url(url) == tuple_url(issuer + '/protocol/openid-connect/auth') and not urlsplit(url).fragment)
    params = parse_qs(urlsplit(url).query, keep_blank_values=True)
    for name, value in {'client_id': CLIENT, 'redirect_uri': callback, 'response_type': 'code',
                        'code_challenge_method': 'S256'}.items():
        need(params.get(name) == [value])
    for name in ('state', 'code_challenge'):
        need(len(params.get(name, [])) == 1 and re.fullmatch('[A-Za-z0-9_.~-]{16,256}', params[name][0]))
    need(len(params.get('scope', [])) == 1 and 'openid' in params['scope'][0].split())
    return params['state'][0]


def credentials(config):
    need(set(config) == {'username', 'passwordFile', 'totpFile', 'subject', 'entityId'})
    uuid(config['subject']); uuid(config['entityId'])
    username = config['username']
    passwd = pin(config['passwordFile']).decode().removesuffix('\n')
    otp = json.loads(pin(config['totpFile']))
    need(re.fullmatch('[A-Za-z0-9_.@-]{1,128}', username) and 12 <= len(passwd) <= 256 and
         '\n' not in passwd and '\r' not in passwd and set(otp) == {'seed', 'algorithm'} and
         re.fullmatch('[A-Z2-7]{16,128}', otp['seed']) and otp['algorithm'] in {'sha1', 'sha256'})
    return username, passwd, otp


def otp_now(otp):
    seed = otp['seed']
    key = base64.b32decode(seed + '=' * (-len(seed) % 8))
    mac = hmac.digest(key, (int(time.time()) // 30).to_bytes(8, 'big'), otp['algorithm'])
    offset = mac[-1] & 15
    return f'{(int.from_bytes(mac[offset:offset+4], "big") & 0x7fffffff) % 1000000:06d}'


def tool(config):
    need(set(config) == {'path', 'sha256'})
    path = Path(config['path'])
    need(path.is_absolute() and path.resolve() == path and path.is_file() and os.access(path, os.X_OK))
    with path.open('rb') as stream:
        need(hashlib.file_digest(stream, 'sha256').hexdigest() == config['sha256'])
    return str(path)


class Bao:
    def __init__(self, config):
        need(set(config) == {'ca', 'leafSha256'} and HASH.fullmatch(config['leafSha256']))
        self.ca = pin(config['ca'])
        self.leaf = config['leafSha256']
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_verify_locations(cadata=self.ca.decode('ascii'))
        self.calls = []
        self._principal_ids = {}

    def bind_actor(self, token, entity_id):
        entity_id = uuid(entity_id)
        need(token not in self._principal_ids or self._principal_ids[token] == entity_id)
        self._principal_ids[token] = entity_id

    def call(self, method, path, token=None, body=None, expected=200):
        need(method in {'GET', 'LIST', 'POST', 'DELETE'} and re.fullmatch(r'/v1/[A-Za-z0-9/_-]+', path))
        conn = http.client.HTTPSConnection('bao', 8200, context=self.tls, timeout=15)
        try:
            conn.connect()
            need(hmac.compare_digest(sha(conn.sock.getpeercert(binary_form=True)), self.leaf))
            headers = {'Accept': 'application/json'}
            if token is not None:
                need(re.fullmatch(r'[A-Za-z0-9._~-]{16,4096}', token))
                headers['X-Vault-Token'] = token
            if body is not None:
                headers['Content-Type'] = 'application/json'
            conn.request(method, path, None if body is None else encoded(body), headers)
            reply = conn.getresponse()
            raw = reply.read(LIMIT + 1)
            statuses = (expected,) if type(expected) is int else expected
            need(len(raw) <= LIMIT and reply.status in statuses)
            row = {'method': method, 'path': path, 'status': reply.status}
            if token in self._principal_ids:
                row['entityId'] = self._principal_ids[token]
            self.calls.append(row)
            return json.loads(raw) if raw else {}
        finally:
            conn.close()


def cluster(api):
    state = api.call('GET', '/v1/sys/seal-status')
    need(state['initialized'] is True and state['sealed'] is False and state['type'] == 'shamir' and
         type(state['t']) is int and state['t'] >= 2 and re.fullmatch('[a-zA-Z0-9_-]{8,128}', state['cluster_id']))
    return state['cluster_id']


def data_path(record):
    need(PATH.fullmatch(record))
    return MOUNT + '/data/' + record


def forbidden_paths(record):
    return ('keykeeper-team-adjacent/data/' + record, 'keykeeper/data/' + record, 'sys/policies/acl',
            'sys/policies/acl/' + POLICY, 'sys/auth', 'sys/mounts',
            'auth/' + AUTH + '/role/' + ROLE)


def uuid(value):
    need(str(UUID(value)) == value and UUID(value).int != 0)
    return value


SESSION_RULES = {'auth/token/lookup-self': ['read'], 'auth/token/revoke-self': ['update'],
                 'sys/capabilities-self': ['update']}
APP_RULES = {MOUNT + '/data/*': ['create', 'read', 'update'], MOUNT + '/metadata': ['list'],
             MOUNT + '/metadata/*': ['list', 'read']}


POLICY_RULE = re.compile(r'\s*path\s+"([A-Za-z0-9_/*-]+)"\s*\{\s*capabilities\s*=\s*'
                         r'(\[\s*"[a-z]+"(?:\s*,\s*"[a-z]+")*\s*\])\s*\}')


def exact_policy(text, expected):
    need(isinstance(text, str) and len(text) <= 8192)
    text = re.sub(r'(?m)^\s*#[^\n]*$', '', text)
    seen = {}
    pos = 0
    while text[pos:].strip():
        match = POLICY_RULE.match(text, pos)
        need(match is not None and match[1] not in seen)
        seen[match[1]] = sorted(json.loads(match[2]))
        pos = match.end()
    need(seen == expected)
    return seen


def observed_mount(api, token, mount, method):
    doc = api.call('GET', '/v1/sys/auth', token)['data'][mount + '/']
    need(doc['type'] == method and re.fullmatch('[A-Za-z0-9_-]{8,128}', doc['accessor']))
    return doc['accessor']


def observed_actor(api, token, entity_id, subject, accessor, groups, issuer=ISSUER):
    entity = api.call('GET', '/v1/identity/entity/id/' + uuid(entity_id), token)['data']
    name = 'p0-keykeeper-' + sha((issuer + '\0' + uuid(subject)).encode())
    need(entity['id'] == entity_id and entity['name'] == name and entity['disabled'] is False and
         entity['metadata'] == {'issuer': issuer, 'subject': subject} and not entity.get('policies') and
         (entity['group_ids'] or []) == groups and (entity['direct_group_ids'] or []) == groups and
         not entity['inherited_group_ids'] and not entity.get('merged_entity_ids') and len(entity['aliases']) == 1)
    alias = entity['aliases'][0]
    need(alias['mount_accessor'] == accessor and alias['name'] == subject and
         alias['canonical_id'] == entity_id and not alias.get('merged_from_canonical_ids'))
    return {'subject': subject, 'entity': entity_id, 'alias': uuid(alias['id']), 'accessor': accessor}


def observed_group(api, token, group_id, required, excluded=(), exact=False):
    doc = api.call('GET', '/v1/identity/group/id/' + uuid(group_id), token)['data']
    members = doc['member_entity_ids'] or []
    need(doc['id'] == group_id and doc['name'] == GROUP and doc['type'] == 'internal' and
         doc['policies'] == [POLICY] and not doc.get('member_group_ids') and not doc.get('parent_group_ids') and
         not doc.get('alias') and len({uuid(value) for value in members}) == len(members) and
         set(required) <= set(members) and not set(excluded) & set(members) and (not exact or set(required) == set(members)))
    return {'id': group_id, 'name': doc['name'], 'policy': POLICY, 'members': sorted(members)}


def observed_auth(api, token, mount, method, client, subject=None, *, issuer=ISSUER):
    oidc = method == 'oidc'
    need((oidc and subject is None) or (method == 'jwt' and uuid(subject)))
    config = api.call('GET', '/v1/auth/' + mount + '/config', token)['data']
    need(config['bound_issuer'] == config['oidc_discovery_url'] == issuer and
         config['jwt_supported_algs'] == ['RS256'] and not config.get('default_role') and
         config.get('oidc_client_id', '') == (client if oidc else ''))
    raw = api.call('GET', '/v1/auth/' + mount + '/role/' + ROLE, token)['data']
    need(raw['role_type'] == method and raw['user_claim'] == 'sub' and raw['bound_audiences'] == [client] and
         raw['bound_claims_type'] == 'string' and raw['bound_claims'] == ({'azp': client} if oidc else
                                                                      {'azp': client, 'typ': 'Bearer'}) and
         not raw.get('groups_claim') and not raw.get('verbose_oidc_logging') and not raw.get('token_period') and
         not raw.get('token_num_uses') and not raw.get('token_bound_cidrs') and raw['token_policies'] == [SESSION] and
         raw['token_no_default_policy'] is True and raw['token_type'] == 'service' and
         raw['token_ttl'] == raw['token_explicit_max_ttl'] == SESSION_TTL and raw.get('bound_subject', '') == (subject or ''))
    if oidc:
        need(sorted(raw['allowed_redirect_uris']) == sorted([UI_CALLBACK, CLI_CALLBACK]) and
             config['oidc_response_types'] == ['code'] and config['oidc_response_mode'] == 'query')
    else:
        need(all(raw[k] == -1 for k in ('clock_skew_leeway', 'expiration_leeway', 'not_before_leeway')))
    return {'config': {key: config.get(key) for key in ('bound_issuer', 'oidc_discovery_url', 'jwt_supported_algs',
                                                       'default_role', 'oidc_client_id', 'oidc_response_types',
                                                       'oidc_response_mode', 'oidc_discovery_ca_pem')}, 'role': raw}


def inspection_token(api, token, policy):
    info = api.call('GET', '/v1/auth/token/lookup-self', token)['data']
    need(info['policies'] == [policy] and info.get('token_policies', [policy]) == [policy] and
         not info.get('identity_policies') and not info.get('external_namespace_policies') and info['type'] == 'service' and
         type(info['ttl']) is int and 0 < info['ttl'] <= 900)


def keykeeper_identity(api, context, observer, issuer=ISSUER):
    member, outsider = context['member'], context['outsider']
    group_id = uuid(context['principalGroupId'])
    entities = [uuid(actor['entityId']) for actor in (member, outsider)]
    need(len(set(entities)) == 2 and uuid(member['subject']) != uuid(outsider['subject']))
    paths = ('auth/token/lookup-self', 'sys/auth', 'identity/group/id/' + group_id,
             'auth/' + AUTH + '/config', 'auth/' + AUTH + '/role/' + ROLE,
             *('identity/entity/id/' + identity for identity in entities),
             *('sys/policies/acl/' + name for name in (KEYKEEPER_OBSERVER, POLICY, SESSION)))
    exact_policy(api.call('GET', '/v1/sys/policies/acl/' + KEYKEEPER_OBSERVER, observer)['data']['policy'],
                 dict.fromkeys(paths, ['read']))
    accessor = observed_mount(api, observer, AUTH, 'oidc')
    assignment = observed_group(api, observer, group_id, entities[:1], entities[1:])
    actors = [observed_actor(api, observer, actor['entityId'], actor['subject'], accessor, groups, issuer)
              for actor, groups in ((member, [group_id]), (outsider, []))]
    need(actors[0]['alias'] != actors[1]['alias'])
    rules = {name: exact_policy(api.call('GET', '/v1/sys/policies/acl/' + name, observer)['data']['policy'], expected)
             for name, expected in ((POLICY, APP_RULES), (SESSION, SESSION_RULES))}
    return sha(encoded({'assignment': assignment, 'actors': actors, 'policies': rules,
                        'authentication': observed_auth(api, observer, AUTH, 'oidc', CLIENT, issuer=issuer)}))


def principal_access(api, token, record, entity, auth_path, assigned):
    """Same effective rights projection for both methods; auth path checks provenance only."""
    info = api.call('GET', '/v1/auth/token/lookup-self', token)['data']
    application = [POLICY] if assigned else []
    need(info['path'] == auth_path and info['meta']['role'] == ROLE and info['type'] == 'service' and
         info.get('token_policies', info['policies']) == [SESSION] and
         sorted(info['policies']) in ([SESSION], sorted([SESSION] + application)) and
         (info.get('identity_policies') or []) == application and not info.get('external_namespace_policies') and
         type(info['ttl']) is int and 0 < info['ttl'] <= SESSION_TTL and uuid(info['entity_id']) == uuid(entity))
    api.bind_actor(token, entity)
    path = MOUNT + '/data/' + record
    application_caps = {path: APP_RULES[MOUNT + '/data/*'], MOUNT + '/metadata': ['list'],
                        MOUNT + '/metadata/' + record: ['list', 'read']}
    forbidden = forbidden_paths(record) + tuple(MOUNT + '/' + p + '/' + record for p in ('delete', 'destroy', 'undelete'))
    expected = SESSION_RULES | (application_caps if assigned else dict.fromkeys(application_caps, ['deny'])) | dict.fromkeys(forbidden, ['deny'])
    observed = api.call('POST', '/v1/sys/capabilities-self', token, {'paths': list(expected)})
    need({key: sorted(observed[key]) for key in expected} == expected)
    return expected


def grant(api, token, record, install, entity, assigned):
    expected = principal_access(api, token, record, entity, CALLBACK_API.removeprefix('/v1/'), assigned)
    path = data_path(record)
    if not assigned:
        api.call('GET', '/v1/' + path, token, expected=403)
        api.call('LIST', '/v1/' + MOUNT + '/metadata/demos', token, expected=403)
    api.call('GET', '/v1/' + path, expected=403)
    for denied in forbidden_paths(record):
        api.call('GET', '/v1/' + denied, token, expected=403)
    if install and assigned:
        # No destructive probe ever targets the qualification record.
        spare = record + '-delete-denial-' + secrets.token_hex(12)
        api.call('DELETE', '/v1/' + MOUNT + '/data/' + spare, token, expected=403)
        api.call('POST', '/v1/' + MOUNT + '/destroy/' + spare, token, {'versions': [1]}, expected=403)
    return sha(encoded({'entity': entity, 'capabilities': expected}))


def verify_value(doc, value, version):
    metadata = doc['metadata']
    need(type(metadata['version']) is int and metadata['version'] == version and
         metadata['destroyed'] is False and metadata['deletion_time'] == '' and
         set(doc['data']) == {'value'} and isinstance(doc['data']['value'], str) and
         hmac.compare_digest(doc['data']['value'], value))


def require_cas(api, token, record, version):
    # Put the wrong version and then omit CAS. A success is a failing, non-replayable attempt.
    # Use the current value so an unexpected acceptance never leaks other data into the record.
    value = api.call('GET', '/v1/' + data_path(record), token)['data']['data']['value']
    for extra in ({'options': {'cas': version - 1}}, {}):
        denied = api.call('POST', '/v1/' + data_path(record), token, {'data': {'value': value}} | extra, expected=400)
        text = ' '.join(denied['errors']).lower()
        need(('check-and-set' in text or 'cas' in text) and
             ('did not match' in text if extra else 'required' in text or 'must specify' in text))
    verify_value(api.call('GET', '/v1/' + data_path(record), token)['data'], value, version)


def owner_gate(request, restore):
    root = Path(request['artifactDirectory'])
    invocation = request['invocation']
    gate = private_json(root / 'qualification-case-gate.json')
    raw_intent, raw_context = (read(root / name) for name in ('intent.json', 'context.json'))
    need(gate['schemaVersion'] == 2 and gate['invocationId'] == invocation['invocationId'] and
         gate['caseIntentSha256'] == sha(raw_intent) and invocation == json.loads(raw_intent) and
         gate['contextSha256'] == sha(raw_context) == invocation['contextSha256'] and
         request['context'] == json.loads(raw_context) and
         gate['mode'] == ('QCLIENT_RUNNER' if invocation['surface'] == 'WEB' else 'HOST_NATIVE') and
         all((gate[key] is not None) == restore for key in ('sourceStopped', 'privateReadiness')))
    return gate


def admission(request, surface):
    invocation, cfg = request['invocation'], request['context']
    phase = invocation['binding']['phase']
    generation = invocation['binding']['generationId']
    restore = phase == 'RESTORE'
    need(request['schemaVersion'] == 1 and invocation['serviceId'] == 'keykeeper' and
         invocation['surface'] == surface and invocation['variant'] == ('BROWSER' if surface == 'WEB' else 'NATIVE') and
         invocation['journey'] == 'workflow' and phase in {'INSTALL', 'RESTORE'} and GEN.fullmatch(generation) and
         set(invocation['requiredAssertions']) == assertions(surface, restore) and
         request['url'] == (UI if surface == 'WEB' else ORIGIN))
    expected = {'endpoint', 'member', 'outsider', 'browserTool', 'bundle', 'principalGroupId', 'observerToken'} | (
        {'baoTool'} if surface == 'HEADLESS' else set()) | ({'recovery'} if restore else set())
    if 'portableSite' in invocation['binding']:
        need(cfg['portableCaseUrl'] == request['url'])
        expected.add('portableCaseUrl')
    # Executor-owned source paths are consumed only by the dispatcher, not used as credentials.
    need(set(cfg) - {'sourceObservation', 'sourceInvocation'} == expected)
    gate = owner_gate(request, restore)
    bundle = json.loads(pin(cfg['bundle']))
    need(bundle['request']['id'] == generation)
    sealed = [m['spec'] for m in bundle['members'] if m['spec']['name'] == generation + '-v2']
    need(len(sealed) == 1 and sealed[0]['fragmentBinding']['recipe'] == RECIPE and
         sealed[0]['fragmentBinding']['phase'] == phase)
    uuid(cfg['principalGroupId'])
    for key in ('subject', 'entityId'):
        need(uuid(cfg['member'][key]) != uuid(cfg['outsider'][key]))
    source = request['sourceOracle']
    kind = 'ui' if surface == 'WEB' else 'cli'
    if restore:
        need(set(source) == {'schemaVersion', 'generationId', 'sourceBundleSha256', 'clusterId', 'path', 'version',
                             'valueSha256', 'grantSha256', 'callersSha256', 'identitySha256'} and source['schemaVersion'] == 2 and
             GEN.fullmatch(source['generationId']) and source['generationId'] != generation and
             all(HASH.fullmatch(source[k]) for k in ('sourceBundleSha256', 'valueSha256', 'grantSha256', 'callersSha256', 'identitySha256')) and
             PATH.fullmatch(source['path']) and source['path'].startswith('demos/acceptance-' + kind + '-') and
             type(source['version']) is int and source['version'] == 2)
        recovery_admission(request, bundle, gate)
        record = source['path']
    else:
        need(source is None and not bundle.get('recoverySourceKopia') and not bundle.get('recoverySourceArchiveSha256'))
        record = 'demos/acceptance-' + kind + '-' + sha(invocation['invocationId'].encode())[:24]
    return restore, record


def recovery_admission(request, bundle, gate):
    """Read existing owner proofs; never inspect/load plaintext custody or run a restore command."""
    cfg, source = request['context'], request['sourceOracle']
    generation = bundle['request']['id']
    lineage = bundle['recoverySourceKopia']
    need(set(cfg['recovery']) == {'snapshot', 'localAgePlan', 'localAgeResult', 'unsealResult'})
    lineage_raw = pin(cfg['recovery']['snapshot'])
    need(json.loads(lineage_raw) == lineage and lineage['generation'] == source['generationId'] and
         lineage['bundleSha256'] == source['sourceBundleSha256'] and not bundle.get('recoverySourceArchiveSha256') and
         not bundle['request'].get('baoBootstrapOperation') and
         not any(p.get('oneShot', False) for member in bundle['members'] for p in member['spec']['processes']))
    processes = {p['id'] for member in bundle['members'] for p in member['spec']['processes']}
    need({'bao', 'keycloak'} <= processes)
    age_plan_raw = pin(cfg['recovery']['localAgePlan'])
    age_plan = json.loads(age_plan_raw)
    age_result = json.loads(pin(cfg['recovery']['localAgeResult']))
    unseal = json.loads(pin(cfg['recovery']['unsealResult']))
    fields = ('sourceGeneration', 'targetGeneration', 'snapshotSha256', 'originalInitSha256',
              'localAgeIdentitySha256', 'recipientSha256', 'originalIssuerResultSha256')
    need(all(age_result[k] == age_plan[k] for k in fields) and
         all(HASH.fullmatch(age_plan[k]) for k in fields[2:]) and
         age_plan['sourceGeneration'] == source['generationId'] and age_plan['targetGeneration'] == generation and
         age_plan['snapshotSha256'] == sha(lineage_raw) and
         age_result['encryptedArchiveSha256'] == age_plan['ciphertext']['sha256'] and
         age_result['decryptedOriginalInitSha256'] == age_plan['originalInitSha256'] and
         age_result['qualificationScope'] == 'LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE' and
         age_result['nativeDecryptionVerified'] is True and age_result['independentOffsiteCustodyVerified'] is False and
         unseal['generation'] == generation and unseal['bundleSha256'] == cfg['bundle']['sha256'] and
         unseal['originalIssuerResultSha256'] == age_plan['originalIssuerResultSha256'] ==
         bundle['request']['recoveredBaoOriginal']['sha256'] and
         unseal['localAgePlanSha256'] == sha(age_plan_raw) and
         unseal['servedLeafDerSha256'] == cfg['endpoint']['leafSha256'] and
         unseal['effectiveCaSha256'] == cfg['endpoint']['ca']['sha256'] and
         unseal['result'] == 'initialized-unsealed-original-raft')
    # qualified-runner has already validated these owner-projected gate pins; require
    # them also here so a context dictionary cannot stand in for source-stop/isolation.
    root = Path(request['artifactDirectory'])
    def owner_proof(key, name):
        path = 'owner-proofs/' + name + '.json'
        need(gate[key]['path'] == path)
        return json.loads(pin({'path': str(root / path), 'sha256': gate[key]['sha256']}))
    stopped = owner_proof('sourceStopped', 'source-stopped')
    need(bool(stopped['fences']))
    if 'snapshot' in stopped:  # Still-held original capture.
        need(stopped['snapshot'] == lineage and stopped['access']['generation'] == source['generationId'] and
             stopped['access']['bundleSha256'] == source['sourceBundleSha256'])
    else:  # Direct-source quiescence against the original snapshot.
        need(stopped['schemaVersion'] == 2 and stopped['snapshotSha256'] == sha(lineage_raw) and
             stopped['source'] == {'id': source['generationId'], 'bundleSha256': source['sourceBundleSha256']} and
             stopped['target'] == {'id': generation, 'bundleSha256': cfg['bundle']['sha256']})
    ready = owner_proof('privateReadiness', 'private-readiness')
    members = [member for member in bundle['members'] if member['spec']['name'] == ready['name']]
    need(len(members) == 1 and members[0]['runtimeFingerprint'] == ready['fingerprint'] and
         not members[0]['spec'].get('ingress') and not members[0]['spec'].get('nativeIngress') and
         'ingress-egress' not in members[0]['spec']['networks'] and ready['maintenanceId'] is None and
         {'bao', 'keycloak'} <= {p['id'] for p in members[0]['spec']['processes']} and
         {'bao', 'keycloak'} <= {s['id'] for s in ready['statuses'] if s['state'] == 'running'})


@contextmanager
def quiet():
    # Libraries/child browsers can otherwise print URLs, callback codes and selectors.
    sys.stdout.flush()
    sys.stderr.flush()
    stdout, stderr = os.dup(1), os.dup(2)
    try:
        with open(os.devnull, 'wb') as sink:
            os.dup2(sink.fileno(), 1)
            os.dup2(sink.fileno(), 2)
            yield
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(stdout, 1)
        os.dup2(stderr, 2)
        os.close(stdout)
        os.close(stderr)


def child_env(home):
    return {'HOME': str(home), 'TMPDIR': str(home), 'PATH': '/usr/bin:/bin', 'LANG': 'C',
            'XDG_CONFIG_HOME': str(home), 'XDG_CACHE_HOME': str(home)}


class Browser:
    def __init__(self, driver, cfg, env, issuer=ISSUER):
        self.issuer = issuer
        self.browser = driver.chromium.launch(executable_path=tool(cfg), headless=True, env=env,
                                             args=['--no-proxy-server'])

    @contextmanager
    def page(self, callback=UI_CALLBACK):
        context = self.browser.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False)
        try:
            def route(request_route):
                url = urlsplit(request_route.request.url)
                if ((url.scheme, url.netloc) in {('https', 'bao:8200'), tuple_url(self.issuer)[:2]} or
                        callback == CLI_CALLBACK and tuple_url(url.geturl()) == tuple_url(CLI_CALLBACK)):
                    request_route.continue_()
                else:
                    request_route.abort()
            context.route('**/*', route)
            yield context.new_page()
        finally:
            context.close()

    def close(self):
        self.browser.close()


def idp_signin(page, actor, callback, issuer=ISSUER):
    state = check_authorization(page.url, callback, issuer)
    username, passwd, otp = actor
    page.locator('input[name=username]').fill(username)
    page.locator('input[name=password]').fill(passwd)
    page.locator('#kc-login').click()
    totp = page.locator('input[name=otp]')
    totp.wait_for(state='visible', timeout=20000)
    need(tuple_url(page.url)[:2] == tuple_url(issuer)[:2] and
         urlsplit(page.url).path.startswith(urlsplit(issuer).path + '/login-actions/'))
    totp.fill(otp_now(otp))
    with page.expect_request(lambda r: tuple_url(r.url) == tuple_url(callback), timeout=30000) as req:
        page.locator('form#kc-otp-login-form [type=submit]').click()
    params = parse_qs(urlsplit(req.value.url).query)
    need(params.get('state') == [state] and len(params.get('code', [])) == 1 and not params.get('error'))
    return state, params['code'][0]


def ui_login(page, actor, issuer=ISSUER):
    page.goto(UI, wait_until='domcontentloaded')
    page.locator('[data-test-auth-method="oidc"], [data-test-auth-method="keykeeper-oidc"]').click()
    # Custom mount and role are explicit, never inherited from a default auth method.
    path = page.locator('input[name=path], [data-test-auth-path] input')
    if not path.is_visible():
        page.get_by_text('Sign in with a different path', exact=False).click()
    path.fill(AUTH)
    page.locator('input[name=role], [data-test-role] input').fill(ROLE)
    with page.expect_popup(timeout=30000) as popup:
        page.get_by_role('button', name=re.compile(r'^Sign in')).click()
    popup.value.wait_for_url(issuer + '/protocol/openid-connect/auth?*')
    with page.context.expect_event('response', predicate=lambda r: tuple_url(r.url) == tuple_url(ORIGIN + CALLBACK_API),
                                   timeout=30000) as response:
        state, code = idp_signin(popup.value, actor, UI_CALLBACK, issuer)
    callback = response.value
    params = parse_qs(urlsplit(callback.url).query)
    need(callback.request.method == 'GET' and params.get('state') == [state] and params.get('code') == [code])
    need(callback.status == 200)
    return callback.json()['auth']['client_token']


class WebSession:
    """Context-wide HTTP gate, installed before navigation (also covers the OIDC popup).

    Only an INSTALL member may arm a single exact KV request during each Save.
    Falling back chains through Browser.page's private-origin allowlist.
    """
    def __init__(self, page, issuer, record, *, install_member=False):
        need(PATH.fullmatch(record) and record.startswith('demos/acceptance-ui-'))
        self.page, self.issuer, self.record = page, issuer, record
        self.base = UI + 'vault/secrets/' + MOUNT + '/kv/'
        self.details = self.base + record.replace('/', '%2F') + '/details'
        self.endpoint = ORIGIN + '/v1/' + data_path(record)
        self.install_member, self.next_cas = install_member, 0
        self.pending = self.sent = self.token = None
        self.refused = False
        page.context.route('**/*', self.route)

    def same_caller(self, request):
        return (self.token is not None and request.redirected_from is None and request.frame == self.page.main_frame and
                hmac.compare_digest(request.header_value('x-vault-token') or '', self.token))

    def permits(self, request):
        if request.method in {'GET', 'HEAD', 'LIST', 'OPTIONS'}:
            return True
        if request.method == 'POST' and request.url == ORIGIN + '/v1/sys/capabilities-self':
            return True  # read-only query with a POST verb
        if self.token is None:
            return ((request.method in {'PUT', 'POST'} and
                     request.url == ORIGIN + '/v1/auth/' + AUTH + '/oidc/auth_url') or
                    (request.method == 'POST' and tuple_url(request.url) ==
                     tuple_url(self.issuer + '/login-actions/authenticate')))
        if (not self.install_member or self.pending is None or request.method not in {'PUT', 'POST'} or
                request.url != self.endpoint or not self.same_caller(request)):
            return False
        cas, value = self.pending
        body = request.post_data_json
        if (not isinstance(body, dict) or body != {'options': {'cas': cas}, 'data': {'value': value}} or
                type(body['options']['cas']) is not int):
            return False
        self.pending, self.sent = None, request  # consume before forwarding; never retry
        return True

    def route(self, route):
        try:
            allowed = not self.refused and self.permits(route.request)
        except Exception:  # Malformed JSON, unavailable frame/header, etc.; no request details in logs.
            allowed = False
        if allowed:
            route.fallback()
        else:
            self.refused = True
            route.abort()

    def login(self, actor):
        self.token = ui_login(self.page, actor, self.issuer)
        return self.token

    def save(self, cas, value):
        need(not self.refused and self.install_member and self.token and self.pending is None and
             self.next_cas == cas and cas in (0, 1))
        self.pending, self.sent = (cas, value), None
        try:
            with self.page.expect_response(lambda r: self.sent is not None and r.request == self.sent) as reply:
                self.page.get_by_role('button', name='Save', exact=True).click()
            need(not self.refused and self.pending is None and reply.value.status == 200)
            version = reply.value.json()['data']['version']
            need(type(version) is int and version == cas + 1)
            self.next_cas += 1
        except BaseException:
            # The UI may have committed the version even when its reply was lost.
            # This session must never re-arm either Save after an uncertain outcome.
            self.refused = True
            raise
        finally:
            self.pending = self.sent = None


def ui_denials(session, actual):
    page = session.page
    listing = ORIGIN + '/v1/' + MOUNT + '/metadata/demos'
    for view, requests in ((session.base + 'list/demos/', {('LIST', listing), ('GET', listing + '?list=true')}),
                           (session.details, {('GET', session.endpoint)})):
        with page.expect_response(lambda r: (r.request.method, r.url) in requests) as response:
            page.goto(view)
        reply = response.value
        need(session.same_caller(reply.request) and reply.status == 403 and
             any(isinstance(e, str) and e.lower() == 'permission denied' for e in reply.json()['errors']))
        # Candidate 2.7.2 UI locator; a generic error, login or seal screen is not an ACL decision.
        denial = re.compile(r'^(permission denied|access denied)[.!]?$', re.I)
        page.get_by_role('alert').filter(has_text=denial).wait_for(state='visible')
        name = session.record.split('/')[1]
        need(not session.refused and page.url == view and page.get_by_text(actual, exact=True).count() == 0 and
             page.get_by_role('link', name=name, exact=True).count() == 0 and
             page.get_by_role('button', name=re.compile('^Show (value|secret)', re.I)).count() == 0 and
             (view == session.details or page.get_by_text(name, exact=True).count() == 0))


def ui_record(session, value, version, expected_digest):
    page, record, base, details = session.page, session.record, session.base, session.details
    need(version == 2 and session.install_member == (value is not None) == (expected_digest is None))
    if session.install_member:
        # Native KV create/edit forms. Require the server write replies (not a success toast).
        page.goto(base + 'create')
        page.locator('input[data-test-secret-path], input[name=path]').fill(record)
        page.locator('input[data-test-kv-key], input[name=key]').fill('value')
        page.locator('[data-test-kv-value] :is(textarea,input), textarea[name=value], input[name=value]').fill(value[0])
        session.save(0, value[0])
        page.goto(details)
        page.get_by_role('link', name='Create new version', exact=True).click()
        page.locator('[data-test-kv-value] :is(textarea,input), textarea[name=value], input[name=value]').fill(value[1])
        session.save(1, value[1])
    with page.expect_response(lambda r: r.url == session.endpoint and r.request.method == 'GET') as readback:
        page.goto(details)
    need(session.same_caller(readback.value.request) and readback.value.status == 200 and
         page.url == details and not session.refused)
    doc = readback.value.json()['data']
    actual = doc['data']['value']
    verify_value(doc, actual if value is None else value[1], version)
    if expected_digest is not None:
        need(hmac.compare_digest(sha(actual.encode()), expected_digest))  # before reveal
    # Require actual displayed, unmasked value on the native UI, without taking a screenshot.
    page.get_by_role('button', name=re.compile('^Show (value|secret)', re.I)).click()
    page.get_by_text(actual, exact=True).wait_for(state='visible')
    return actual


class Cli:
    def __init__(self, cfg, home, api):
        self.bin = tool(cfg)
        ca = home / 'bao-ca.pem'
        with ca.open('xb') as stream:
            stream.write(api.ca)
        self.env = child_env(home) | {'BAO_ADDR': ORIGIN, 'BAO_CACERT': str(ca), 'BAO_MAX_RETRIES': '0',
                                     'BAO_DISABLE_REDIRECTS': 'true', 'BAO_CLIENT_TIMEOUT': '20s'}

    def login(self, browser, actor):
        argv = [self.bin, 'login', '-no-store', '-format=json', '-method=oidc', '-path=' + AUTH, 'role=' + ROLE,
                'callbackmode=client', 'listenaddress=127.0.0.1', 'callbackhost=127.0.0.1', 'port=8250',
                'skip_browser=true']
        with subprocess.Popen(argv, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                raw = b''
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([proc.stdout], [], [], max(0, deadline - time.monotonic()))
                    need(ready)
                    chunk = os.read(proc.stdout.fileno(), 8192)
                    need(chunk and len(raw) + len(chunk) < LIMIT)
                    raw += chunk
                    match = re.search(rb'https://[^\s]+[\r\n]', raw)
                    if match:
                        url = match[0].strip().decode('ascii')
                        check_authorization(url, CLI_CALLBACK, browser.issuer)
                        break
                else:
                    raise RuntimeError('Missing native callback')
                with browser.page(CLI_CALLBACK) as page:
                    page.goto(url, wait_until='domcontentloaded')
                    idp_signin(page, actor, CLI_CALLBACK, browser.issuer)
                    tail, _ = proc.communicate(timeout=20)
                need(proc.returncode == 0 and len(tail) + len(raw) <= LIMIT)
                payload = (raw[match.end():] + tail).strip()
                return json.loads(payload[payload.index(b'{'):])['auth']['client_token']
            finally:
                if proc.poll() is None:
                    proc.kill()

    def command(self, *args, token, data=None):
        reply = subprocess.run([self.bin, *args], input=data, stdin=subprocess.DEVNULL if data is None else None,
                               env=self.env | {'BAO_TOKEN': token}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=30, check=False)
        need(reply.returncode == 0 and len(reply.stdout) <= LIMIT)
        return json.loads(reply.stdout)

    def record(self, token, record, value, version, restore):
        mount = '-mount=' + MOUNT
        if not restore:
            for cas, val in enumerate(value):
                doc = self.command('kv', 'put', '-format=json', mount, '-cas=' + str(cas), record, 'value=-',
                                   token=token, data=val.encode())
                need(doc['data']['version'] == cas + 1)
        listing = self.command('kv', 'list', '-format=json', MOUNT + '/demos', token=token)
        need(record.split('/')[1] in listing)
        metadata = self.command('kv', 'metadata', 'get', '-format=json', mount, record, token=token)
        need(metadata['data']['current_version'] == version)
        doc = self.command('kv', 'get', '-format=json', mount, '-version=' + str(version), record, token=token)['data']
        actual = doc['data']['value']
        verify_value(doc, actual if restore else value[1], version)
        return actual


def workflow(request, surface, api, browser, cli, restore, record):
    cfg = request['context']
    source = request['sourceOracle']
    cluster_id = cluster(api)
    if restore:
        need(cluster_id == source['clusterId'])
    member, outsider = (credentials(cfg[key]) for key in ('member', 'outsider'))
    need(member[0].casefold() != outsider[0].casefold() and member[1] != outsider[1] and
         member[2]['seed'] != outsider[2]['seed'] and
         all(cfg['member'][key] != cfg['outsider'][key] for key in ('subject', 'entityId')))
    observer = pin(cfg['observerToken']).decode('ascii').removesuffix('\n')
    need(re.fullmatch('[A-Za-z0-9._~-]{24,4096}', observer))
    inspection_token(api, observer, KEYKEEPER_OBSERVER)
    issuer = selected_issuer(request, ISSUER)
    identity = keykeeper_identity(api, cfg, observer, issuer)
    callers = sha(encoded([uuid(cfg['principalGroupId'])] + [uuid(cfg[key][k]) for key in ('member', 'outsider')
                                                             for k in ('subject', 'entityId')]))
    if restore:
        need(hmac.compare_digest(callers, source['callersSha256']) and hmac.compare_digest(identity, source['identitySha256']))
    web = surface == 'WEB'
    need(web == (cli is None))
    if web and restore:
        need(record == source['path'] and source['version'] == 2)

    def use_member(member_page, outsider_token, absent):
        value = None if restore else [secrets.token_hex(32), secrets.token_hex(32)]
        version = source['version'] if restore else 2
        if web:
            session = WebSession(member_page, issuer, record, install_member=not restore)
            token = session.login(member)
        else:
            token = cli.login(browser, member)
        need(token not in {outsider_token, observer})
        try:
            grant_hash = sha(encoded([grant(api, token, record, not restore, cfg['member']['entityId'], True), absent]))
            if restore:
                need(hmac.compare_digest(source['grantSha256'], grant_hash))
            actual = (cli.record(token, record, value, version, restore) if cli is not None else
                      ui_record(session, value, version, source['valueSha256'] if restore else None))
            api_doc = api.call('GET', '/v1/' + data_path(record), token)['data']
            verify_value(api_doc, actual, version)
            if not restore:
                require_cas(api, token, record, version)
            digest = sha(actual.encode())
            if restore:
                need(hmac.compare_digest(digest, source['valueSha256']))
            need(cluster(api) == cluster_id and keykeeper_identity(api, cfg, observer, issuer) == identity)
        finally:
            api.call('POST', '/v1/auth/token/revoke-self', token, expected=204)
        api.call('GET', '/v1/' + data_path(record), token, expected=403)
        need(not web or not session.refused)
        return actual, digest, grant_hash, version

    with browser.page() as no_grant:
        if web:
            control = WebSession(no_grant, issuer, record)
            outsider_token = control.login(outsider)
        else:
            outsider_token = cli.login(browser, outsider)
        need(outsider_token != observer)
        try:
            absent = grant(api, outsider_token, record, False, cfg['outsider']['entityId'], False)
            if web:
                with browser.page() as member_page:
                    actual, digest, grant_hash, version = use_member(member_page, outsider_token, absent)
                # The exact record now exists and was read back by the member. No second login.
                ui_denials(control, actual)
                # Do not confuse an expired/revoked session with the original outsider's ACL.
                principal_access(api, outsider_token, record, cfg['outsider']['entityId'],
                                 CALLBACK_API.removeprefix('/v1/'), False)
                need(not control.refused)
        finally:
            api.call('POST', '/v1/auth/token/revoke-self', outsider_token, expected=204)
    if not web:
        with browser.page() as member_page:
            _, digest, grant_hash, version = use_member(member_page, outsider_token, absent)
    if restore:
        return source
    return {'schemaVersion': 2, 'generationId': request['invocation']['binding']['generationId'],
            'sourceBundleSha256': cfg['bundle']['sha256'], 'clusterId': cluster_id, 'path': record,
            'version': version, 'valueSha256': digest, 'grantSha256': grant_hash, 'callersSha256': callers,
            'identitySha256': identity}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True, type=Path)
    parser.add_argument('--result', required=True, type=Path)
    args = parser.parse_args()
    try:
        need(__debug__)
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        raw = read(args.request)
        request = json.loads(raw)
        root = Path(request['artifactDirectory'])
        need(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
             stat.S_IMODE(root.stat().st_mode) == 0o700 and args.result.parent == root and not args.result.exists())
        invocation = request['invocation']['invocationId']
        surface = request['invocation']['surface']
        need(surface in {'HEADLESS', 'WEB'})
        attempt = root / 'native-bao-attempt.json'
        save(attempt, {'invocationId': invocation, 'requestSha256': sha(raw)})
        cfg = request['context']
        with quiet():
            restore, record = admission(request, surface)
            api = Bao(cfg['endpoint'])
            # Disposable in-memory browser profile and CLI home. Browser state is never an artifact.
            with tempfile.TemporaryDirectory(prefix='acceptance-bao-', dir='/dev/shm') as home:
                # Strip debug/tracing/proxy/keylog and ambient credentials before driver launch.
                os.environ.clear()
                os.environ.update(child_env(home))
                from playwright.sync_api import sync_playwright
                with sync_playwright() as driver:
                    browser = Browser(driver, cfg['browserTool'], child_env(home), selected_issuer(request, ISSUER))
                    try:
                        cli = Cli(cfg['baoTool'], Path(home), api) if surface == 'HEADLESS' else None
                        oracle = workflow(request, surface, api, browser, cli, restore, record)
                    finally:
                        browser.close()
        proof = root / 'native-bao-observations.json'
        save(proof, {'invocationId': invocation, 'surface': surface, 'baoApi': api.calls})
        save(args.result, {'schemaVersion': 1, 'invocationId': invocation,
                           'assertions': dict.fromkeys(sorted(assertions(surface, restore)), True), 'oracle': oracle,
                           'artifacts': {path.name: sha(read(path)) for path in (attempt, proof)}})
    except (Exception, KeyboardInterrupt):
        print('Native Bao journey refused or uncertain; retain intent and do not replay writes.', file=sys.stderr)
        raise SystemExit(1) from None

"""Reader for the retained owner OpenBao infrastructure contract (never an issuer)."""
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat

RECIPE = 'private-native-bao-v1'
PORTABLE_RECIPE = 'private-native-bao-principals-v2'
ORIGIN = 'https://bao:8200'
ENTRY = '/v1/p0-infra/data/original'
POLICY = 'p0v3-bao-infra'
INSTALL = {'authorization-denial', 'ordinary-boot-sealed', 'recovery-unseal-binding',
           'root-retirement', 'scoped-access', 'threshold-unseal'}
RESTORE = INSTALL | {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
TARGET = {'generation', 'bundleSha256', 'member', 'runtimeFingerprint', 'cid', 'startSha256',
          'webIPv4', 'caSha256', 'leafSha256'}
PROOF = {'schemaVersion', 'target', 'phase', 'bootInitialized', 'bootSealed', 'threshold', 'shares',
         'sealedProgress', 'clusterId', 'originalInitSha256', 'scopedTokenSha256', 'scopedAccessorSha256',
         'rootAccessorSha256', 'rootRevokeStatus', 'rootLookupDeniedStatus', 'valueSha256', 'version', 'recovery'}
RECOVERY = {'originalProofSha256', 'originalIssuerSha256', 'snapshotSha256', 'raftArchiveSha256',
            'raftImportResultSha256', 'agePlanSha256', 'ageResultSha256'}
ORIGINAL = {'schemaVersion', 'generationId', 'sourceBundleSha256', 'originalProofSha256',
            'clusterId', 'valueSha256', 'version'}
SLOT = re.compile(r'/mnt/media/p0-v3/release-generations/(q-[a-f0-9]{12})/bao-custody/\1/\1-bao-infrastructure-token')


def need(value):
    if not value:
        raise RuntimeError('Native Bao infrastructure custody or readback refused')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sha(text):
    return isinstance(text, str) and re.fullmatch('[a-f0-9]{64}', text) is not None


def generation(text):
    return isinstance(text, str) and re.fullmatch('q-[a-f0-9]{12}', text) is not None


def cluster(text):
    return isinstance(text, str) and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', text) is not None


def shape(obj, keys):
    need(type(obj) is dict and set(obj) == keys)
    return obj


def directory(path):
    need(path.is_absolute() and path.resolve() == path)
    st = path.stat()
    need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.getuid())


def private(path, maximum=65536):
    path = Path(path)
    directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        st = os.fstat(handle.fileno())
        need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.getuid() and
             st.st_nlink == 1 and 0 < st.st_size <= maximum)
        raw = handle.read(maximum + 1)
        need(len(raw) == st.st_size)
        return raw


def load(raw):
    def distinct(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs))
        return obj
    return json.loads(raw.decode('utf8'), object_pairs_hook=distinct,
                      parse_constant=lambda _: need(False))


def pinned(pin, expected_path, read, maximum=65536):
    shape(pin, {'path', 'sha256'})
    need(pin['path'] == str(expected_path) and sha(pin['sha256']))
    raw = read(expected_path, maximum)
    need(digest(raw) == pin['sha256'])
    return raw


def check_target(target):
    shape(target, TARGET)
    need(generation(target['generation']) and target['member'] == target['generation'] + '-v2' and
         all(sha(target[f]) for f in TARGET - {'generation', 'member', 'webIPv4'}))
    ip = ipaddress.IPv4Address(target['webIPv4'])
    need(str(ip) == target['webIPv4'] and any(ip in ipaddress.IPv4Network(net) for net in
         ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


def check_proof(proof, target, phase):
    shape(proof, PROOF)
    check_target(target)
    need(proof['target'] == target and type(proof['schemaVersion']) is int and proof['schemaVersion'] == 1 and
         proof['phase'] == phase and proof['bootInitialized'] is (phase == 'RESTORE') and proof['bootSealed'] is True and
         type(proof['threshold']) is int and proof['threshold'] == 2 and type(proof['shares']) is int and proof['shares'] == 3 and
         type(proof['sealedProgress']) is list and len(proof['sealedProgress']) == 1 and
         type(proof['sealedProgress'][0]) is int and proof['sealedProgress'][0] == 1 and cluster(proof['clusterId']) and
         type(proof['rootLookupDeniedStatus']) is int and proof['rootLookupDeniedStatus'] == 403 and
         type(proof['version']) is int and proof['version'] == 1 and
         all(sha(proof[k]) for k in ('valueSha256', 'originalInitSha256', 'scopedTokenSha256',
                                    'rootAccessorSha256', 'scopedAccessorSha256')) and
         proof['rootAccessorSha256'] != proof['scopedAccessorSha256'])
    if phase == 'INSTALL':
        need(type(proof['rootRevokeStatus']) is int and proof['rootRevokeStatus'] == 204 and proof['recovery'] is None)
    else:
        need(proof['rootRevokeStatus'] is None)
        need(all(sha(value) for value in shape(proof['recovery'], RECOVERY).values()))


def oracle_from(proof, raw):
    return {'schemaVersion': 1, 'generationId': proof['target']['generation'],
            'sourceBundleSha256': proof['target']['bundleSha256'], 'originalProofSha256': digest(raw),
            'clusterId': proof['clusterId'], 'valueSha256': proof['valueSha256'], 'version': proof['version']}


def gate(root, invocation, context, read):
    # Same immutable post-start owner gate already checked by qualified-runner.py.
    intent = read(root / 'intent.json', 65536)
    context_raw = read(root / 'context.json', 1048576)
    started = shape(load(read(root / 'qualification-case-gate.json', 65536)),
                    {'schemaVersion', 'invocationId', 'mode', 'caseIntentSha256', 'contextSha256',
                     'client', 'ingress', 'sourceStopped', 'privateReadiness'})
    need(load(intent) == invocation and load(context_raw) == context and
         type(started['schemaVersion']) is int and started['schemaVersion'] == 2 and
         started['invocationId'] == invocation['invocationId'] and started['mode'] == 'HOST_NATIVE' and
         started['contextSha256'] == invocation['contextSha256'] == digest(context_raw) and
         started['caseIntentSha256'] == digest(intent) and started['client'] is None and started['ingress'] is None)
    for field, name, key in (('sourceStopped', 'source-stopped', 'quiescenceSha256'),
                             ('privateReadiness', 'private-readiness', 'readinessSha256')):
        if invocation['binding']['phase'] == 'INSTALL':
            need(started[field] is None)
        else:
            expected = 'owner-proofs/' + name + '.json'
            pin = shape(started[field], {'path', 'sha256'})
            need(pin['path'] == expected and pin['sha256'] == context[key] and sha(pin['sha256']) and
                 digest(read(root / expected, 4194304)) == pin['sha256'])


class BaoReadback:
    def __init__(self, target, ca):
        self.target = target
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_verify_locations(cadata=ca.decode('ascii'))
        self.calls = []

    def get(self, path, token=None, status=200):
        need(path in {'/v1/sys/seal-status', '/v1/auth/token/lookup-self', '/v1/sys/mounts', ENTRY})
        conn = http.client.HTTPSConnection('bao', 8200, timeout=12, context=self.tls)
        # The owner-pinned CID/IP is the only destination; preserve bao TLS hostname/SNI.
        conn._create_connection = lambda _address, *args: socket.create_connection(
            (self.target['webIPv4'], 8200), *args)
        try:
            conn.connect()
            need(conn.sock.getpeername()[:2] == (self.target['webIPv4'], 8200) and
                 digest(conn.sock.getpeercert(binary_form=True)) == self.target['leafSha256'])
            headers = {'Accept': 'application/json'}
            if token is not None:
                headers['X-Vault-Token'] = token
            conn.request('GET', path, headers=headers)
            response = conn.getresponse()
            self.calls.append({'method': 'GET', 'path': path, 'status': response.status})
            need(response.status == status)
            raw = response.read(65537)
            need(len(raw) <= 65536)
            return load(raw) if status == 200 else None
        finally:
            conn.close()


def require_original_site(site, invocation, context, source, read):
    from portable_site import bound_site
    original_id = source['generation']
    releases = site.evidence_root.parent.parent
    evidence = releases / original_id / 'qualification-evidence'
    intent = Path(context['sourceInvocation'])
    observation = Path(context['sourceObservation'])
    need(str(intent) == context['sourceInvocation'] and str(observation) == context['sourceObservation'] and
         '..' not in intent.parts and intent.name == 'intent.json' and observation == intent.parent / 'native-result.json' and
         intent.parent.name == 'openbao--workflow--headless--native' and evidence in intent.parent.parent.parents)
    original = load(read(intent, 1048576))
    binding, expected = original['binding'], invocation['binding']
    need(binding['phase'] == 'INSTALL' and binding['generationId'] == original_id and original_id != site.generation and
         binding['trialId'] == expected['trialId'] and binding['candidate'] == expected['candidate'] and
         all(original[key] == invocation[key] for key in ('serviceId', 'surface', 'journey', 'variant',
                                                          'inventorySha256', 'manifestSha256', 'runnerSha256')))
    original_pin = releases.parent / 'sources' / original_id / 'portable-site.json'
    need(binding['portableSite']['pin']['path'] == str(original_pin))
    original_site = bound_site(original, str(intent.parent), stopped_install=True)
    need(original_site is not None and original_site.evidence_root == evidence and
         original_site.control_socket == site.control_socket.parent.parent / (original_id + '-v2') / 'owner.sock' and
         all(getattr(original_site, field) == getattr(site, field) for field in (
             'site_id', 'candidate_sha256', 'controller_sha256', 'suite_sha256', 'site_policy_sha256', 'domain', 'issuer', 'hosts')))


def execute(request, api_factory=BaoReadback, read=private):
    shape(request, {'schemaVersion', 'invocation', 'context', 'url', 'artifactDirectory', 'sourceOracle'})
    i = request['invocation']
    phase = i['binding']['phase']
    need(type(request['schemaVersion']) is int and request['schemaVersion'] == 1 and
         (i['serviceId'], i['surface'], i['variant'], i['journey']) == ('openbao', 'HEADLESS', 'NATIVE', 'workflow') and
         re.fullmatch(r'case-[a-f0-9-]{36}', i['invocationId']) and
         phase in ('INSTALL', 'RESTORE') and (request['url'] is None or request['url'] == ORIGIN))
    assertions = RESTORE if phase == 'RESTORE' else INSTALL
    need(len(i['requiredAssertions']) == len(assertions) and set(i['requiredAssertions']) == assertions)
    from portable_site import request_site
    site = request_site(request)
    projected = site is not None and request['url'] is not None
    context = shape(request['context'], {'recipe', 'target', 'proof', 'ca', 'scopedToken'} |
                    ({'portableCaseUrl'} if projected else set()) |
                    ({'originalProof', 'quiescenceSha256', 'readinessSha256', 'sourceInvocation', 'sourceObservation'}
                     if phase == 'RESTORE' else set()))
    target = context['target']
    check_target(target)
    root = Path(request['artifactDirectory'])
    need(context['recipe'] == (PORTABLE_RECIPE if site is not None else RECIPE) and
         target['generation'] == i['binding']['generationId'] and root.name == 'openbao--workflow--headless--native')
    if site is not None:
        evidence = Path(site.evidence_root)
        need(evidence.name == 'qualification-evidence' and evidence.parent.name == site.generation and
             evidence.parent.parent.name == 'releases' and root.resolve() == root and
             root.parent != evidence and evidence in root.parent.parents and
             site.control_socket.name == 'owner.sock' and site.control_socket.parent.name == target['member'] and
             i['binding']['portableSite']['pin']['path'] == str(evidence.parents[2] / 'sources' /
                                                              site.generation / 'portable-site.json') and
             (not projected or context['portableCaseUrl'] == ORIGIN))
    gate(root, i, context, read)
    owned = root / 'openbao-inputs'
    raw = pinned(context['proof'], owned / 'proof.json', read)
    proof = load(raw)
    check_proof(proof, target, phase)
    ca = pinned(context['ca'], owned / 'ca.pem', read)
    need(digest(ca) == target['caSha256'])
    source_oracle = request['sourceOracle']
    if phase == 'INSTALL':
        need(source_oracle is None)
        oracle = oracle_from(proof, raw)
    else:
        original_raw = pinned(context['originalProof'], owned / 'original-proof.json', read)
        original = load(original_raw)
        source_t = original['target']
        check_proof(original, source_t, 'INSTALL')
        for field in ('generation', 'bundleSha256', 'member', 'cid', 'webIPv4'):
            need(target[field] != source_t[field])
        for field in ('clusterId', 'originalInitSha256', 'scopedTokenSha256', 'rootAccessorSha256',
                      'scopedAccessorSha256', 'valueSha256', 'version'):
            need(proof[field] == original[field])
        need(proof['recovery']['originalProofSha256'] == digest(original_raw))
        oracle = shape(source_oracle, ORIGINAL)
        need(oracle_from(original, original_raw) == oracle)
        if site is not None:
            require_original_site(site, i, context, source_t, read)
    slot = context['scopedToken']['path']
    if site is None:
        match = SLOT.fullmatch(slot)
        need(match and match[1] == oracle['generationId'])
    else:
        generation_id = oracle['generationId']  # checked against independently retained original proof
        need(slot == str(Path(site.evidence_root).parent.parent / generation_id / 'bao-custody' /
                         generation_id / (generation_id + '-bao-infrastructure-token')))
    token = pinned(context['scopedToken'], slot, read, 8192)
    need(digest(token) == proof['scopedTokenSha256'] and re.fullmatch(rb'[A-Za-z0-9._~+/-]{16,4096}\n', token))
    token = token[:-1].decode('ascii')
    api = api_factory(target, ca)

    def check_live():
        state = api.get('/v1/sys/seal-status')
        need(state['initialized'] is True and state['sealed'] is False and state['type'] == 'shamir' and
             state['storage_type'] == 'raft' and state['cluster_id'] == proof['clusterId'] and
             type(state['t']) is int and state['t'] == 2 and type(state['n']) is int and state['n'] == 3 and
             type(state['progress']) is int and state['progress'] == 0)

    check_live()
    info = api.get('/v1/auth/token/lookup-self', token)['data']
    need(info['id'] == token and info['policies'] == [POLICY] and info['type'] == 'service' and
         info['orphan'] is True and info['renewable'] is False and type(info['ttl']) is int and
         0 < info['ttl'] <= 86400 and digest(info['accessor'].encode('ascii')) == proof['scopedAccessorSha256'])
    api.get('/v1/sys/mounts', token, status=403)  # authenticated denial, not merely anonymous rejection
    stored = api.get(ENTRY, token)['data']
    version = stored['metadata']['version']
    need(type(version) is int and version == proof['version'] and
         digest(stored['data']['value'].encode('utf8')) == oracle['valueSha256'])
    check_live()
    return {key: True for key in assertions}, oracle, {
        'target': target, 'proofSha256': digest(raw), 'originalProofSha256': oracle['originalProofSha256'],
        'calls': api.calls,
    }

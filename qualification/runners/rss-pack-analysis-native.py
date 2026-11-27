#!/usr/bin/env python3
"""Native RSS pack readback; publisher/jobs submit exactly one fenced direct canonical-bot status."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from contextlib import contextmanager
import http.client
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

PACKS = {'analysis', 'aus-state', 'aus', 'china-state', 'china', 'tas', 'us-state', 'us', 'world'}
GENERATIONS = Path('/mnt/media/p0-v3/release-generations')
RELEASES = Path('/mnt/media/p0-v3/runtime-supervision/releases')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private(path):
    path = Path(path)
    info = path.lstat()
    assert path.is_absolute() and path.resolve() == path and stat.S_ISREG(info.st_mode)
    assert info.st_uid == os.getuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
    assert 0 < info.st_size <= 4194304
    return path.read_bytes()


def directory(path):
    info = path.lstat()
    assert path.is_absolute() and path.resolve() == path and stat.S_ISDIR(info.st_mode)
    assert info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700


def save_bytes(path, data):
    directory(path.parent)
    assert 0 < len(data) <= 4194304
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return sha(data)


def save(path, value):
    return save_bytes(path, json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode())


def controller(digest):
    assert re.fullmatch(r'[a-f0-9]{64}', digest)
    root = RELEASES / digest
    descriptor = root / 'controller.json'
    assert root.resolve() == root and descriptor.resolve() == descriptor
    raw = descriptor.read_bytes()
    assert sha(raw) == digest
    entries = json.loads(raw)
    assert 'bin/p0-v3-platform' in entries and any(name.startswith('lib/') for name in entries)
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if not p.is_dir()}
    assert actual == set(entries) | {'controller.json'}
    for name, pin in entries.items():
        assert re.fullmatch(r'(bin|lib)/[A-Za-z0-9_.-]+', name)
        path = root / name
        info = path.lstat()
        assert path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == 0
        assert stat.S_IMODE(info.st_mode) == pin['mode'] and sha(path.read_bytes()) == pin['sha256']
    return str(root / 'bin/p0-v3-platform')


def native_env():
    env = {'JAVA_HOME': '/usr/lib/jvm/java-21-openjdk-amd64', 'PATH': '/usr/bin:/bin',
           'JAVA_OPTS': '-Xms32m -Xmx256m', 'LANG': 'C.UTF-8', 'HOME': str(Path.home())}
    claim = os.environ.get('P0V3_RSS_QUALIFICATION_SHA256')
    phase_claim = os.environ.get('P0V3_RSS_PHASE_CLAIM_SHA256')
    invocation = os.environ.get('P0V3_CASE_INVOCATION_ID')
    assert (claim is None) == (invocation is None) and claim is not None
    assert re.fullmatch(r'[a-f0-9]{64}', claim) and re.fullmatch(r'[a-f0-9]{64}', phase_claim)
    assert re.fullmatch(r'case-[a-f0-9-]{36}', invocation)
    env.update({'P0V3_CASE_INVOCATION_ID': invocation, 'P0V3_RSS_QUALIFICATION_SHA256': claim,
                'P0V3_RSS_PHASE_CLAIM_SHA256': phase_claim})
    return env


def command(executable, args, success=True):
    result = subprocess.run([executable, *args], capture_output=True, timeout=1800, env=native_env())
    assert len(result.stdout) <= 4194304 and len(result.stderr) <= 4194304
    assert (result.returncode == 0) == success, 'Native RSS command failed or forbidden publication unexpectedly succeeded'
    if not success:
        assert result.returncode == 1 and (b'Active RSS requires an enrolled release-bound schedule' in result.stderr or
            b'Unreconciled RSS qualification forbids unrelated writer or replay' in result.stderr), \
            'Expected explicit publication-authority or qualification-exclusion denial, not an unrelated CLI failure'
    return result.stdout


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def account(origin, token, ca_file, address, leaf_sha256):
    """One private selected-Caddy socket, original SNI/hostname and actual TLS leaf.

    HOST_NATIVE must not resolve the public hostname or borrow a public HTTP client.
    The address and leaf are sealed C1 selected-member issuers, not runner inputs.
    """
    assert origin == 'https://social.datamancy.net'
    parsed = ipaddress.ip_address(address)
    assert parsed.version == 4 and parsed.is_private and not parsed.is_loopback and not parsed.is_link_local
    assert re.fullmatch(r'[a-f0-9]{64}', leaf_sha256)
    assert re.fullmatch(r'[A-Za-z0-9_.-]{20,256}', token)
    tls = ssl.create_default_context(cafile=str(ca_file))
    client = http.client.HTTPSConnection('social.datamancy.net', 443, timeout=30, context=tls)
    client._create_connection = lambda _host, timeout, *_args, **_kwargs: socket.create_connection((address, 443), timeout)
    try:
        client.connect()
        assert sha(client.sock.getpeercert(binary_form=True)) == leaf_sha256, 'Selected social leaf differs from native owner'
        client.request('GET', '/api/v1/accounts/verify_credentials', headers={
            'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
        response = client.getresponse()
        body = response.read(2097153)
        assert len(body) <= 2097152
        return response.status, json.loads(body) if response.status == 200 else None
    finally:
        client.close()


@contextmanager
def feed_server(executable, context, generation, fixture_id, pack, original_manifest):
    """Case+phase-owned GET-only child; externally pinned TLS keys copied once into /run.

    No key generation, image acquisition, product clone, timer enable or public route.
    A stale /run slot remains blocking after interruption: never reset it to retry a POST.
    """
    uid_root = Path('/run/user') / str(os.getuid())
    directory(uid_root)
    root = uid_root / 'rss-fixtures'
    if not root.exists():
        root.mkdir(mode=0o700)
    directory(root)
    generation_dir = root / generation
    if not generation_dir.exists():
        generation_dir.mkdir(mode=0o700)
    directory(generation_dir)
    runtime = generation_dir / fixture_id
    runtime.mkdir(mode=0o700)  # CREATE_NEW: never reuse interrupted synthetic fixture keys or child journal.
    directory(runtime)
    origin = urllib.parse.urlsplit(context['fixtureOrigin'])
    assert origin.scheme == 'https' and origin.hostname == '127.0.0.1' and origin.port in range(49152, 65536)
    assert context['fixtureBaselineUrl'] == context['fixtureOrigin'].rstrip('/') + '/feed/baseline'
    assert context['fixtureNewItemUrl'] == context['fixtureOrigin'].rstrip('/') + '/feed/new'
    ca_bytes = private(context['fixtureCaFile'])
    store_bytes = private(context['fixtureKeyStoreFile'])
    password_bytes = private(context['fixtureKeyStorePasswordFile'])
    assert 0 < len(ca_bytes) <= 65536 and sha(ca_bytes) == context['fixtureCaSha256']
    assert 0 < len(store_bytes) <= 65536 and sha(store_bytes) == context['fixtureKeyStoreSha256']
    assert 24 <= len(password_bytes) <= 257 and sha(password_bytes) == context['fixtureKeyStorePasswordSha256']
    ca_path = runtime / 'fixture-ca.pem'
    store_path = runtime / 'fixture-keystore.p12'
    pass_path = runtime / 'fixture-keystore.pass'
    save_bytes(ca_path, ca_bytes)
    save_bytes(store_path, store_bytes)
    save_bytes(pass_path, password_bytes)
    plan_path = runtime / 'server-plan.json'
    save(plan_path, {'schemaVersion': 1, 'generation': generation, 'fixtureId': fixture_id, 'pack': pack,
                     'port': origin.port, 'serverRoot': str(runtime), 'certificateAuthority': str(ca_path),
                     'caSha256': context['fixtureCaSha256'], 'keyStore': str(store_path),
                     'keyStorePasswordFile': str(pass_path), 'keyStoreSha256': context['fixtureKeyStoreSha256'],
                     'keyStorePasswordSha256': context['fixtureKeyStorePasswordSha256'],
                     'packSourceManifestFile': original_manifest['path'],
                     'packSourceManifestSha256': original_manifest['sha256']})
    launch = {'generation': generation, 'fixtureId': fixture_id, 'controllerSha256': context['controllerSha256'],
              'serverPlanSha256': sha(private(plan_path)),
              'phaseClaimSha256': os.environ['P0V3_RSS_PHASE_CLAIM_SHA256'],
              'caseClaimSha256': os.environ['P0V3_RSS_QUALIFICATION_SHA256']}
    save(runtime / 'child-launch.intent.json', launch)  # Fsync uncertainty BEFORE any listener can bind.
    ca = ssl.create_default_context(cafile=str(ca_path))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=ca))
    process = subprocess.Popen([executable, 'rss', 'fixture-serve', str(plan_path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=native_env())
    lease = None
    start = None
    def child_start():
        data = (Path('/proc') / str(process.pid) / 'stat').read_text().rsplit(') ', 1)[1].split()
        assert len(data) >= 20
        return int(data[19])  # Linux /proc field 22, not elapsed wall clock.
    try:
        start = child_start()
        lease = dict(launch, pid=process.pid, starttime=start)
        lease_path = runtime / 'child-lease.json'
        save(lease_path, lease)  # Durable exact owned child before it can serve its first GET.
        ready = False
        for _ in range(100):
            assert process.poll() is None, 'Case-owned feed fixture process exited before native poll'
            try:
                with opener.open(urllib.request.Request(context['fixtureBaselineUrl']), timeout=1) as response:
                    body = response.read(2097153)
                    assert response.status == 200 and 0 < len(body) <= 2097152 and b'synthetic-baseline' in body
                    ready = True
                    break
            except urllib.error.URLError:
                time.sleep(0.1)
        assert ready, 'Case-owned bounded HTTPS feed fixture did not become ready'
        selected_id = original_manifest['readinessFeedId']
        selected_sha = original_manifest['readinessFeedSha256']
        assert re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', selected_id) and re.fullmatch(r'[a-f0-9]{64}', selected_sha)
        feed_url = context['fixtureOrigin'].rstrip('/') + '/feed/pack/' + selected_id
        with opener.open(urllib.request.Request(feed_url), timeout=5) as response:
            feed_bytes = response.read(65537)
            assert (response.status == 200 and response.geturl() == feed_url and
                    0 < len(feed_bytes) <= 65536 and sha(feed_bytes) == selected_sha and
                    response.headers.get_content_type() == 'application/rss+xml'), \
                'Selected private pack XML did not match the original owner fixture'
        save(runtime / 'child-pack-readiness.json', {'generation': generation, 'fixtureId': fixture_id,
             'caseInvocationId': original_manifest['caseInvocationId'], 'feedId': selected_id,
             'responseSha256': selected_sha, 'serverPlanSha256': launch['serverPlanSha256'],
             'pid': process.pid, 'starttime': start})
        yield
    finally:
        if process.poll() is None:
            if lease is not None:
                assert json.loads(private(runtime / 'child-lease.json')) == lease and child_start() == start, \
                    'Owned feed child PID/starttime or controller closure changed; refuse any broad cleanup'
            # Popen still owns its live child even if the lease could not be fsynced;
            # never send a signal by a reusable PID or delete the pending runtime slot.
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if lease is not None:
                    assert child_start() == start
                else:
                    assert process.poll() is None  # still the Popen-owned child, not a recycled PID
                process.kill(); process.wait(timeout=10)
                raise AssertionError('Exact owned feed fixture child did not stop cleanly')


def validate_observation(observed, pack):
    assert observed['schemaVersion'] == 1 and observed['pack'] == pack and observed['pending'] == 0
    assert observed['feeds']
    for row in observed['feeds']:
        feed = row['feed']
        assert row['items'] and len(row['items']) == len(row['previews'])
        for item, preview in zip(row['items'], row['previews']):
            suffix = ' — ' + feed['source'].strip() + '\n' + item['link']
            available = 500 - len(suffix)
            title = item['title'].strip()
            bounded = title if len(title) <= available else title[:available - 1].rstrip() + '…'
            assert available >= 2 and preview['text'] == bounded + suffix
            assert preview['account'] == feed['account'] and preview['feedId'] == feed['id'] and preview['pack'] == pack
            assert preview['itemId'] == item['id'] and preview['idempotencyKey'] == sha((feed['account'] + '\0' + item['id']).encode())


def execute(request, expected_target='rss-pack-analysis'):
    """One INSTALL server, admitted before any pack GET and held through native ticks.

    The only original workflow intent and original source bytes precede listener
    creation. The context manager owns exact child teardown even on early failure.
    """
    invocation = request['invocation']; binding = invocation['binding']; context = request['context']
    target = invocation['serviceId']
    assert request['schemaVersion'] == 1 and target == expected_target
    assert invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE'
    if binding['phase'] == 'RESTORE':
        return _execute(request, expected_target, server_started=False)
    assert binding['phase'] == 'INSTALL'
    workflow = target in {'mastodon-rss-publisher', 'rss-jobs'}
    assert workflow or target.startswith('rss-pack-')
    pack = 'analysis' if workflow else target[len('rss-pack-'):]
    assert pack in PACKS
    generation = binding['generationId']
    case_id = invocation['invocationId']
    assert re.fullmatch(r'q-[a-f0-9]{12}', generation) and re.fullmatch(r'case-[a-f0-9-]{36}', case_id)
    fixture_id = context['fixtureId'] if workflow else case_id
    assert re.fullmatch(r'rssq-[a-f0-9]{12}' if workflow else r'case-[a-f0-9-]{36}', fixture_id)
    assert request['sourceOracle'] is None
    evidence_root = Path(request['artifactDirectory']); directory(evidence_root)
    generation_root = GENERATIONS / generation
    source_path = evidence_root / 'owner-proofs' / 'rss-pack-source.json'
    source_bytes = private(context['rssPackSourceFile'])
    assert Path(context['rssPackSourceFile']) == source_path and sha(source_bytes) == context['rssPackSourceSha256']
    bound = json.loads(source_bytes)
    assert (bound['schemaVersion'] == 1 and bound['generation'] == generation and
            bound['invocationId'] == case_id and bound['bundleSha256'] == context['bundleSha256'] and
            bound['phaseClaimSha256'] == os.environ['P0V3_RSS_PHASE_CLAIM_SHA256'] and
            bound['host'] == 'social.datamancy.net' and
            bound['privateAddress'] == context['mastodonScopedAddress'] and
            bound['servedLeafSha256'] == context['sourceLeafSha256'] and
            bound['caSha256'] == context['caSha256'])
    manifest_path = generation_root / 'rss' / 'qualification-pack-source' / case_id / 'manifest.json'
    manifest_bytes = private(manifest_path)
    assert sha(manifest_bytes) == bound['originalManifestSha256'] == context['rssPackManifestSha256']
    manifest = json.loads(manifest_bytes)
    assert (manifest['schemaVersion'] == 1 and manifest['generation'] == generation and
            manifest['invocationId'] == case_id and manifest['phaseClaimSha256'] == bound['phaseClaimSha256'] and
            manifest['bundleSha256'] == bound['bundleSha256'] and manifest['pack'] == pack and
            manifest['feeds'] == bound['feeds'] and len(manifest['feeds']) == 47 and
            len({row['id'] for row in manifest['feeds']}) == 47 and
            len({row['account'] for row in manifest['feeds']}) == 47)
    for row in manifest['feeds']:
        assert re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', row['id']) and \
            row['path'] == '/feed/pack/' + row['id'] and re.fullmatch(r'[a-f0-9]{64}', row['responseSha256'])
        assert sha(private(manifest_path.parent / 'feeds' / (row['id'] + '.xml'))) == row['responseSha256']
    ledger_file = evidence_root / 'owner-proofs' / 'rss-feature-ledger.json'
    assert Path(context['rssFeatureLedgerFile']) == ledger_file
    ledger_bytes = private(ledger_file)
    assert sha(ledger_bytes) == context['rssFeatureLedgerSha256']
    ledger = json.loads(ledger_bytes)
    pack_ids = ledger['packFeedIds']; token_hashes = ledger['accountTokenSha256']
    assert (ledger['schemaVersion'] == 1 and ledger['generation'] == generation and
            ledger['bundleSha256'] == bound['bundleSha256'] and ledger['invocationId'] == case_id and
            ledger['phaseClaimSha256'] == bound['phaseClaimSha256'] and ledger['pack'] == pack and
            ledger['originalManifestSha256'] == sha(manifest_bytes) and len(pack_ids) == 9 and
            set(pack_ids) == PACKS and len(token_hashes) == 47 and
            {item for ids in pack_ids.values() for item in ids} ==
                {row['id'] for row in manifest['feeds']} and
            sum(len(ids) for ids in pack_ids.values()) == 47 and
            len(set(token_hashes)) == 47 and len(set(token_hashes.values())) == 47)
    assert set(token_hashes) == {row['account'] for row in manifest['feeds']}
    for account_name, expected_hash in token_hashes.items():
        assert re.fullmatch(r'rss_[a-z0-9_]{1,60}', account_name) and \
            re.fullmatch(r'[a-f0-9]{64}', expected_hash) and \
            sha(private(generation_root / 'rss' / 'tokens' / (account_name + '.token'))) == expected_hash
    intent = {'schemaVersion': 1, 'invocationId': case_id, 'generation': generation,
              'serviceId': target, 'pack': pack, 'fixtureId': fixture_id,
              'action': 'CREATE_NEW', 'publication': 'private-direct-only'}
    save(evidence_root / 'rss-original-workflow.intent.json', intent)
    executable = controller(context['controllerSha256'])
    selected_id = pack_ids[pack][0]
    selected_feed = next(row for row in manifest['feeds'] if row['id'] == selected_id)
    original_manifest = {'path': str(manifest_path), 'sha256': sha(manifest_bytes),
                         'caseInvocationId': case_id, 'readinessFeedId': selected_id,
                         'readinessFeedSha256': selected_feed['responseSha256']}
    with feed_server(executable, context, generation, fixture_id, pack, original_manifest):
        return _execute(request, expected_target, server_started=True)


def _execute(request, expected_target, server_started):
    assert request['schemaVersion'] == 1
    invocation = request['invocation']; binding = invocation['binding']; context = request['context']
    target = invocation['serviceId']; assert target == expected_target
    workflow = target in {'mastodon-rss-publisher', 'rss-jobs'}
    assert workflow or target.startswith('rss-pack-')
    pack = 'analysis' if workflow else target[len('rss-pack-'):]; assert pack in PACKS
    assert invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE'
    generation = binding['generationId']; assert re.fullmatch(r'q-[a-f0-9]{12}', generation)
    restoring = binding['phase'] == 'RESTORE'; assert binding['phase'] in ('INSTALL', 'RESTORE')
    source = request['sourceOracle']
    assert (source is not None) == restoring
    evidence_root = Path(request['artifactDirectory']); directory(evidence_root)
    if restoring:
        from a08_collaboration import startup
        startup(request, source, {'mastodon-db-init', 'mastodon-db-migrate',
            'mastodon-fresh-users', 'mastodon-rss-feature', 'mastodon-db-finalize',
            'mastodon-bridge-journal-init'})
    else:
        assert server_started and json.loads(private(evidence_root / 'rss-original-workflow.intent.json')) == {
            'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'generation': generation, 'serviceId': target, 'pack': pack,
            'fixtureId': context.get('fixtureId') if workflow else invocation['invocationId'],
            'action': 'CREATE_NEW', 'publication': 'private-direct-only'}
    bridge = None
    if restoring:
        bridge_bytes = private(context['bridgeBindingFile'])
        assert sha(bridge_bytes) == context['bridgeBindingSha256']
        bridge_intent = json.loads(bridge_bytes)
        assert bridge_intent['action'] == 'install', 'No claimed bridge without native installed authority'
        bridge = bridge_intent['binding']
        assert bridge['sourceGeneration'] == source['originalGeneration'] and bridge['targetGeneration'] == generation
        assert 'social.datamancy.net' in bridge['originalHosts'] and 'rss-mastodon' in bridge['nativeClientCapabilities']
        assert ipaddress.ip_address(bridge['clientAddress']).is_private and not ipaddress.ip_address(bridge['clientAddress']).is_loopback
        # A13 launches one audited original-SNI client per GET within the target Caddy namespace;
        # the adapter is NEVER a fake persistent bridge client process or host tunnel.
    fixture_id = source['fixtureId'] if restoring else context['fixtureId'] if workflow else invocation['invocationId']
    assert re.fullmatch(r'rssq-[a-f0-9]{12}' if workflow else r'case-[a-f0-9-]{36}', fixture_id)
    if workflow:
        assert context['fixtureId'] == fixture_id, 'Predeclared synthetic bot custody must match the original slot'
    generation_root = GENERATIONS / generation
    # The real publisher's checkpoints/uncertain outbox are distinct from the
    # qualification-only feed fixture. Compare imported *original bytes* before
    # any fixture command; a re-created empty publisher cannot pass RESTORE.
    live_state = generation_root / 'rss' / 'state' / 'rss-state.json'
    installed_bytes = private(live_state)
    installed = json.loads(installed_bytes)
    assert (installed['schemaVersion'] == 1 and re.fullmatch('[a-f0-9]{64}', installed['checksum']) and
            isinstance(installed['publisher']['checkpoints'], list) and
            isinstance(installed['pending'], list) and
            isinstance(installed.get('reconciled', []), list))
    installed_hash = sha(installed_bytes)
    if restoring:
        ledger_file = Path(source['rssFeatureLedgerFile'])
        assert ledger_file == Path(context['sourceInvocation']).parent / 'owner-proofs' / 'rss-feature-ledger.json'
        ledger_bytes = private(ledger_file)
        assert sha(ledger_bytes) == source['rssFeatureLedgerSha256']
        feature_ledger = json.loads(ledger_bytes)
        assert (feature_ledger['generation'] == source['originalGeneration'] and
                feature_ledger['pack'] == pack and feature_ledger['originalManifestSha256'] ==
                source['rssPackManifestSha256'] and len(feature_ledger['accountTokenSha256']) == 47 and
                len(set(feature_ledger['accountTokenSha256'].values())) == 47)
        for account_name, original_sha in feature_ledger['accountTokenSha256'].items():
            assert sha(private(generation_root / 'rss' / 'tokens' / (account_name + '.token'))) == original_sha
        original_state = GENERATIONS / source['originalGeneration'] / 'rss' / 'state' / 'rss-state.json'
        assert (source['originalGeneration'] != generation and
            installed_hash == source['installedPublicationStateSha256'] == sha(private(original_state)) and
            installed['checksum'] == source['installedPublicationChecksum'] and
            not (generation_root / 'rss' / 'schedule').exists()), \
            'Cold imported actual publisher outbox/checkpoint differs; do not reissue RSS state'
    fixtures = generation_root / 'rss-qualification'
    directory(generation_root); directory(fixtures)
    fixture = fixtures / fixture_id
    if not restoring:
        fixture.mkdir(mode=0o700)  # CREATE_NEW; an interrupted install cannot silently regenerate its oracle.
    directory(fixture)
    graph = context['selectedR9Graph']; manifest_bytes = private(context['manifest']['path'])
    manifest = json.loads(manifest_bytes); binding = manifest['fragmentBinding']
    assert (context['canonicalRecipe'] == binding['recipe'] == 'canonical-shared-core-v3' and
        binding['phase'] == ('RESTORE' if restoring else 'INSTALL') and
        manifest['name'] == generation + '-v2' and manifest['store'] == 'CANONICAL_V2' and
        sha(manifest_bytes) == context['manifest']['sha256'] and
        binding['resources']['fragments/v3/canonical/r9/index.yaml'] == graph['indexSha256'] and
        binding['resources']['fragments/v3/canonical/r9/manifest.yaml'] == graph['manifestSha256'] and
        all(re.fullmatch(r'[a-f0-9]{64}', value) for value in graph.values()))
    processes = {item['id']: item for item in manifest['processes']}
    assert {'mastodon', 'mastodon-redis-bridge', 'caddy'} <= set(processes)
    scripts_bytes = private(context['selectedSocialScriptsFile'])
    scripts = json.loads(scripts_bytes)
    config_bytes = private(context['selectedSocialBridgeConfigFile'])
    config = json.loads(config_bytes)
    assert (sha(scripts_bytes) == context['selectedSocialScriptsSha256'] ==
            config['renderedScriptsFileSha256'] and
            sha(config_bytes) == context['selectedSocialBridgeConfigSha256'] and
            scripts['generation'] == config['generation'] == generation and
            scripts['versions'] == config['versions'] ==
                ['mastodon-4.7.4', 'sidekiq-8.1.6', 'sidekiq-unique-jobs-8.1.0', 'sidekiq-scheduler-6.0.2'] and
            scripts['imageManifestSha256'] == config['imageManifestSha256'] == processes['mastodon']['imageId'] and
            1 <= len(scripts['renderedSha256']) <= 64 and
            all(re.fullmatch(r'[a-f0-9]{40}', key) and re.fullmatch(r'[a-f0-9]{64}', value)
                for key, value in scripts['renderedSha256'].items()))
    if restoring:
        assert scripts['renderedSha256'] == source['renderedScriptDigests'] and \
            scripts['imageManifestSha256'] == source['scriptImageManifestSha256']
        assert not any(item.get('oneShot', False) for item in processes.values()), 'Original RSS initializer replayed'
    executable = controller(context['controllerSha256'])
    state = fixture / 'state'; original = fixture / 'feed-items.json'
    if restoring:
        assert source['originalGeneration'] != generation
        directory(state)
    else:
        assert not state.exists(), 'First-poll fixture state must be fresh, never a checkpoint reset'
    # Native owned-generation readback, not a caller-authored success/isolation boolean.
    audit = json.loads(command(executable, ['release', 'generation-audit', generation, context['bundleSha256']]))
    assert audit['id'] == generation and audit['bundleSha256'] == context['bundleSha256']
    member = next(row for row in audit['members'] if row['name'] == context['mastodonMember'])
    assert member['existingResources'] > 0
    if restoring:
        assert member['maintenanceId'] and any(row['state'] == 'running' for row in member['statuses'])
    observed = json.loads(command(executable, ['rss', 'pack-observe', 'restore' if restoring else 'install', pack, str(state), str(original)]))
    validate_observation(observed, pack)
    assert sha(private(original)) == observed['fixtureSha256']
    checkpoint = private(state / 'rss-state.json')
    assert sha(checkpoint) == observed['checkpointSha256']
    accounts = []
    origin = request.get('url') or context['mastodonOrigin']
    assert origin == context.get('mastodonOrigin', origin) == 'https://social.datamancy.net'
    token_root = Path(context['tokenDirectory']); directory(token_root)
    assert token_root == generation_root / 'rss' / 'tokens'
    ca = Path(context['caFile']); assert sha(private(ca)) == context['caSha256']
    address = context['mastodonScopedAddress'] if not restoring else None
    leaf = context['sourceLeafSha256'] if not restoring else None
    if not restoring:
        assert account(origin, 'invalid-synthetic-bearer-not-a-real-token', ca, address, leaf)[0] in (401, 403)
    original_accounts = {row['account']: row for row in source['accounts']} if restoring else {}
    pinned_accounts = json.loads(command(executable, ['rss', 'account-list'])) if workflow else [
        row['feed']['account'] for row in observed['feeds']]
    assert len(pinned_accounts) == len(set(pinned_accounts)) and set(row['feed']['account'] for row in observed['feeds']) <= set(pinned_accounts)
    if workflow:
        assert len(pinned_accounts) == 47 and pinned_accounts == sorted(pinned_accounts)
    for expected in pinned_accounts:
        token_bytes = private(token_root / (expected + '.token'))
        token_sha = sha(token_bytes)
        if restoring:
            assert original_accounts[expected]['tokenSha256'] == token_sha, 'Original RSS principal credential changed'
        if restoring:
            identity = json.loads(command(executable, ['rss', 'restored-account', generation,
                context['bridgeBindingFile'], context['bridgeBindingSha256'], str(ca), context['caSha256'],
                str(token_root / (expected + '.token')), expected]))
            code = 200
        else:
            code, identity = account(origin, token_bytes.decode().strip(), ca, address, leaf)
        assert code == 200 and identity['acct'] == expected and identity['bot'] is True
        assert re.fullmatch(r'[0-9]{1,32}', identity['id']) and isinstance(identity['statuses_count'], int) and identity['statuses_count'] >= 0
        accounts.append({'account': expected, 'id': identity['id'], 'statuses': identity['statuses_count'],
                         'tokenSha256': token_sha})
    assert len({row['id'] for row in accounts}) == len(accounts)
    if workflow:
        # Genuine release enrollment and timer shape are independently read from the pinned
        # controller; no enabled timer is restored or inferred from the unit text.
        schedule_root = generation_root / 'rss' / 'schedule'
        if restoring:
            assert not schedule_root.exists(), 'Recovered RSS may not inherit scheduler/live authority'
            schedule = {'restoredScheduleAbsent': True}
        else:
            expected_binding = context['scheduleBindingSha256']
            assert re.fullmatch(r'[a-f0-9]{64}', expected_binding)
            units = json.loads(command(executable, ['rss', 'schedule-units', str(schedule_root), expected_binding]))
            assert len(units) == 2 and all(name.startswith('p0v3-rss-' + generation) for name in units)
            service = next(value for key, value in units.items() if key.endswith('.service'))
            timer = next(value for key, value in units.items() if key.endswith('.timer'))
            assert 'rss schedule-tick ' + str(schedule_root) + ' ' + expected_binding in service
            assert 'OnUnitInactiveSec=900s' in timer and 'Unit=p0v3-rss-' + generation + '.service' in timer
            assert not (schedule_root / 'enabled').exists(), 'No production schedule can be enabled during native qualification'
            schedule = {'bindingSha256': expected_binding, 'timerSha256': sha(timer.encode()), 'serviceSha256': sha(service)}
        if target == 'mastodon-rss-publisher':
            if not restoring:
                # The 47 original private-Caddy token/ID reads above are the actual
                # verification. The CLI verify-accounts uses public DNS/JdkRssHttp.
                accounts_check = 'Verified 47 distinct RSS bot accounts; private selected-Caddy read-only' 
                assert len(accounts) == 47 and len({row['id'] for row in accounts}) == 47
            else:
                accounts_check = 'restored-authority-disabled'
        else:
            accounts_check = 'synthetic-publisher-only'
    # Never attempt a poll (including a negative write) against imported original state.
    # On INSTALL, journal the negative attempt even if an authorization regression makes
    # the attempted publication uncertain; never retry an interrupted fixture.
    if not restoring:
        save(evidence_root / 'rss-active-poll-denial.intent.json', {
            'generation': generation, 'invocationId': invocation['invocationId'],
            'stateSha256': sha(checkpoint), 'action': 'DENY_ACTIVE_PUBLICATION'})
        command(executable, ['rss', 'poll', 'active', str(state), origin, str(token_root)], success=False)
    assert private(state / 'rss-state.json') == checkpoint
    native_fixture = None
    remote_evidence = None
    bot_token_hash = None
    if workflow:
        if restoring:
            bot_file = generation_root / 'rss' / 'qualification-custody' / fixture_id / 'bot.token'
            bot_token_hash = sha(private(bot_file))
            assert bot_token_hash == source['syntheticTokenSha256']
            native_fixture = json.loads(command(executable, ['rss', 'fixture-readback', str(fixture),
                context['bridgeBindingFile'], context['bridgeBindingSha256']]))
            assert native_fixture == source['nativeFixture'] and native_fixture['phase'] == 'REMOTE_RECONCILED'
            remote_evidence = json.loads(private(fixture / 'native-remote-evidence.json'))
            assert remote_evidence == source['remoteEvidence']
            assert not (generation_root / 'rss' / 'fixture-timers' / fixture_id).exists(), \
                'Restored native fixture must never inherit its executable timer'
        else:
            fixture_origin = urllib.parse.urlsplit(context['fixtureOrigin'])
            assert fixture_origin.scheme == 'https' and fixture_origin.hostname == '127.0.0.1' and fixture_origin.port in range(49152, 65536)
            assert not fixture_origin.username and not fixture_origin.password and fixture_origin.path in ('', '/')
            ca_bytes = private(context['fixtureCaFile'])
            assert sha(ca_bytes) == context['fixtureCaSha256'] and len(ca_bytes) <= 65536
            synthetic_account = context['fixtureSyntheticAccount']
            assert re.fullmatch(r'rssq_[a-f0-9]{12}', synthetic_account) and synthetic_account not in {row['account'] for row in accounts}
            custody = generation_root / 'rss' / 'qualification-custody' / fixture_id
            directory(custody)
            synthetic_token = Path(context['fixtureSyntheticTokenFile'])
            assert synthetic_token == custody / 'bot.token'
            token_bytes = private(synthetic_token)
            assert 20 <= len(token_bytes) <= 512 and re.fullmatch(rb'[A-Za-z0-9_.-]{20,256}\n?', token_bytes)
            bot_token_hash = sha(token_bytes)
            assert re.fullmatch(r'[a-f0-9]{64}', context['fixtureSyntheticTokenSha256']) and \
                bot_token_hash == context['fixtureSyntheticTokenSha256'], \
                'Predeclared canonical bot credential changed before any network effect'
            # Fixed real canonical principal: foreign bearer denied before the one direct POST.
            denied, _ = account(origin, 'invalidforeignsyntheticcredential00', ca, address, leaf)
            assert denied == 401, 'Actual Mastodon did not reject a foreign bot bearer'
            code, actual_bot = account(origin, token_bytes.decode().strip(), ca, address, leaf)
            assert code == 200 and actual_bot['acct'] == synthetic_account and actual_bot['bot'] is True
            assert actual_bot['followers_count'] == 0 and actual_bot['following_count'] == 0
            save_bytes(fixture / 'fixture-ca.pem', ca_bytes)  # Feed-only loopback trust anchor.
            mastodon_ca = private(context['caFile'])
            assert sha(mastodon_ca) == context['caSha256']
            save_bytes(fixture / 'mastodon-ca.pem', mastodon_ca)  # Canonical product CA pinned separately.
            bound = {'schemaVersion': 1, 'generation': generation, 'bundleSha256': context['bundleSha256'],
                     'pack': pack, 'origin': context['fixtureOrigin'], 'baselineUrl': context['fixtureBaselineUrl'],
                     'newItemUrl': context['fixtureNewItemUrl'], 'tokenFile': str(synthetic_token),
                     'caFile': str(fixture / 'fixture-ca.pem'), 'caSha256': context['fixtureCaSha256'],
                     'syntheticAccount': synthetic_account, 'mastodonOrigin': origin,
                     'mastodonCaFile': str(fixture / 'mastodon-ca.pem'), 'mastodonCaSha256': context['caSha256'],
                     'mastodonScopedAddress': address, 'mastodonLeafSha256': leaf,
                     'controllerSha256': context['controllerSha256'], 'userId': os.getuid(), 'intervalSeconds': 900}
            binding_path = fixture / 'native-fixture-binding.json'
            save(binding_path, bound)
            if server_started:  # Outer execute owns the ONE fixture server through all native ticks.
                save(evidence_root / 'rss-enroll.intent.json', {'generation': generation, 'invocationId': invocation['invocationId'],
                    'bindingSha256': sha(private(binding_path)), 'action': 'CREATE_NEW_PRIVATE_TIMER'})
                timer_digest = command(executable, ['rss', 'fixture-enroll', str(fixture), str(binding_path)]).decode().strip()
                assert re.fullmatch(r'[a-f0-9]{64}', timer_digest)
                timer_units = json.loads(command(executable, ['rss', 'fixture-units', str(fixture), timer_digest]))
                assert len(timer_units) == 2
                service = next(value for name, value in timer_units.items() if name.endswith('.service'))
                timer = next(value for name, value in timer_units.items() if name.endswith('.timer'))
                assert 'rss fixture-tick ' + str(fixture) + ' ' + timer_digest in service
                assert 'OnUnitInactiveSec=900s' in timer and 'Unit=p0v3-rss-fixture-' in timer
                save(evidence_root / 'rss-baseline-tick.intent.json', {'generation': generation, 'timerSha256': timer_digest,
                    'action': 'FIRST_PRIVATE_POLL_SILENT'})
                baseline = json.loads(command(executable, ['rss', 'fixture-tick', str(fixture), timer_digest]))
                assert baseline['phase'] == 'FIRST_POLL_SILENT' and baseline['remoteStatusId'] is None
                save(evidence_root / 'rss-send-tick.intent.json', {'generation': generation, 'timerSha256': timer_digest,
                    'feedId': baseline['feedId'], 'action': 'ONE_PRIVATE_DIRECT_POST_ACK_LOST'})
                attempted = json.loads(command(executable, ['rss', 'fixture-tick', str(fixture), timer_digest]))
                assert attempted['phase'] == 'REAL_POST_ACK_LOST' and re.fullmatch(r'[0-9]{1,32}', attempted['remoteStatusId'])
                save(evidence_root / 'rss-held-tick.intent.json', {'generation': generation, 'timerSha256': timer_digest,
                    'attemptedStatusId': attempted['remoteStatusId'], 'action': 'NO_REPLAY'})
                repeated = json.loads(command(executable, ['rss', 'fixture-tick', str(fixture), timer_digest]))
                assert repeated['phase'] == 'HELD_NO_REPLAY' and repeated['stateSha256'] == attempted['stateSha256']
                native_fixture = json.loads(command(executable, ['rss', 'fixture-reconcile', str(fixture), timer_digest]))
                assert native_fixture['phase'] == 'REMOTE_RECONCILED' and native_fixture['remoteStatusId'] == attempted['remoteStatusId']
                assert native_fixture['responseSha256'] and native_fixture['feedId'] == baseline['feedId']
                remote_evidence = json.loads(command(executable, ['rss', 'fixture-evidence', str(fixture), timer_digest]))
                assert remote_evidence['observedStatuses'] == remote_evidence['baselineStatuses'] + 1
                assert remote_evidence['accountId'] == actual_bot['id'] and remote_evidence['statusId'] == native_fixture['remoteStatusId']
    oracle = {'fixtureId': fixture_id, 'originalGeneration': generation, 'pack': pack, 'observation': observed,
              'accounts': accounts, 'rssFeatureLedgerFile': source['rssFeatureLedgerFile'] if restoring else context['rssFeatureLedgerFile'],
              'rssFeatureLedgerSha256': source['rssFeatureLedgerSha256'] if restoring else context['rssFeatureLedgerSha256'],
              'rssPackManifestSha256': source['rssPackManifestSha256'] if restoring else context['rssPackManifestSha256'],
              'installedPublicationStateSha256': installed_hash,
              'installedPublicationChecksum': installed['checksum'],
              'renderedScriptDigests': scripts['renderedSha256'],
              'scriptImageManifestSha256': scripts['imageManifestSha256']}
    if workflow:
        oracle['nativeFixture'] = native_fixture
        oracle['remoteEvidence'] = remote_evidence
        oracle['syntheticTokenSha256'] = bot_token_hash
    if workflow and not restoring:
        oracle['schedule'] = schedule
        oracle['allAccountsCheck'] = accounts_check
    elif workflow:
        assert re.fullmatch(r'[a-f0-9]{64}', context['sourceScheduleBindingSha256'])
        assert source['schedule']['bindingSha256'] == context['sourceScheduleBindingSha256']
        assert schedule == {'restoredScheduleAbsent': True}
        oracle['schedule'] = source['schedule']
        oracle['allAccountsCheck'] = source['allAccountsCheck']
    if restoring:
        assert accounts == source['accounts'], \
            'Original RSS bot account IDs, status counts or credential hashes changed; never reset them'
        oracle['originalGeneration'] = source['originalGeneration']
        oracle['accounts'] = source['accounts']  # Historical counters are an exact readback oracle, never a reset target.
        assert oracle == source, 'Recovered original RSS fixture/account/checkpoint differs'
    supported = {'pack-membership', 'account-binding', 'attribution', 'checkpoint-preservation', 'first-poll-silence', 'authorization-denial'}
    if workflow:
        supported |= {'deduplication', 'publication-gate', 'uncertain-send-reconciliation', 'scheduled-poll'}
    if restoring:
        supported |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    required = set(invocation['requiredAssertions']); assert required <= supported
    artifact = evidence_root / 'rss-pack-observation.json'
    digest = save(artifact, {'observation': observed, 'accounts': accounts, 'nativeFixture': native_fixture,
                             'remoteEvidence': remote_evidence, 'generationAudit': audit,
                             'schedule': schedule if workflow else None})
    artifacts = {artifact.name: digest}
    if not restoring:
        for name in ('rss-original-workflow.intent.json', 'rss-active-poll-denial.intent.json'):
            artifacts[name] = sha(private(evidence_root / name))
        if workflow:
            for name in ('rss-enroll.intent.json', 'rss-baseline-tick.intent.json',
                         'rss-send-tick.intent.json', 'rss-held-tick.intent.json'):
                artifacts[name] = sha(private(evidence_root / name))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'assertions': {key: True for key in sorted(required)},
            'artifacts': artifacts, 'oracle': oracle}


def main(expected_target='rss-pack-analysis'):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--result', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    result = execute(json.loads(private(args.request)), expected_target)
    save(args.result, result)


if __name__ == '__main__':
    main()

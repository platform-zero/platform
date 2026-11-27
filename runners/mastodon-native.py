#!/usr/bin/python3
"""Original Mastodon SQL/account/media authority over the sealed native client netns.

A qualification token never becomes a source for a new historical rss_* principal.
Unknown media/status acknowledgements retain O_EXCL intents and cannot be retried.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports/effects')
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import time
import select
from urllib.parse import urlencode, urlsplit

HOST = 'social.datamancy.net'
NATIVE = {'authorization-denial', 'media-readback', 'oauth-streaming', 'scoped-access'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
HEX = re.compile(r'[0-9a-f]{64}\Z')
COMMON_SHA256 = '1cd9ab4c56c178dbed68f7d50540f860e774c59651f28cc1e376d414f0354561'
COMMON_SOURCE = Path(__file__).with_name('mail_social_qualified.py')
if COMMON_SOURCE.is_symlink() or hashlib.sha256(COMMON_SOURCE.read_bytes()).hexdigest() != COMMON_SHA256:
    raise SystemExit('Original social restricted-client source changed')
PODMAN = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false',
          '--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf',
          '--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph',
          '--runroot=/run/p0-v3-canonical-v2/store',
          '--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks']
# The store layout is shared by the selected release; the deployment name and
# process graph MUST come from the sealed r9 manifest, never the old v2 recipe.


def need(value, message='Original Mastodon authority/readback missing'):
    if not value:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path, limit=1048576):
    from social_phase_client import private as protected
    return protected(path, limit)


def save(path, value):
    from social_phase_client import local
    file = local(path)
    data = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    need(file.is_absolute() and file.parent.is_dir() and
         stat.S_IMODE(file.parent.stat().st_mode) == 0o700 and file.parent.stat().st_uid == os.getuid())
    fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())
    directory = os.open(file.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(data)


def inspect(container_id):
    need(re.fullmatch(r'[a-f0-9]{64}', container_id))
    result = subprocess.run(PODMAN + ['inspect', container_id], capture_output=True, timeout=25)
    need(result.returncode == 0 and len(result.stdout) <= 1048576)
    rows = json.loads(result.stdout)
    need(len(rows) == 1 and rows[0]['Id'] == container_id)
    return rows[0]


def observed(invocation, context, phase):
    from social_phase_client import admitted
    need(phase == invocation['binding']['phase'])
    manifest_bytes = private(context['manifest']['path'])
    need(digest(manifest_bytes) == context['manifest']['sha256'])
    return admitted({'invocation': invocation, 'context': context, 'artifactDirectory': '/case'},
                    json.loads(manifest_bytes))
    generation = invocation['binding']['generationId']
    need(re.fullmatch(r'q-[a-f0-9]{12}', generation))
    manifest = json.loads(private(context['manifest']['path']))
    name = generation + '-v2'
    graph = context['selectedR9Graph']
    binding = manifest['fragmentBinding']
    resources = binding['resources']
    need(set(graph) == {'indexSha256', 'manifestSha256'} and
         all(HEX.fullmatch(value) for value in graph.values()) and
         context['canonicalRecipe'] == binding['recipe'] == 'canonical-shared-core-v3' and
         binding['phase'] == phase and
         resources['fragments/v3/canonical/r9/index.yaml'] == graph['indexSha256'] and
         resources['fragments/v3/canonical/r9/manifest.yaml'] == graph['manifestSha256'] and
         digest(private(context['manifest']['path'])) == context['manifest']['sha256'] and
         manifest['name'] == name and manifest['store'] == 'CANONICAL_V2')
    members = {item['id']: item for item in manifest['processes']}
    need({'mastodon', 'streaming', 'sidekiq', 'postgres', 'valkey', 'caddy',
          'mastodon-redis-bridge'} <= set(members) and
         (phase == 'INSTALL' or not any(item.get('oneShot', False) for item in members.values())),
         'Original Mastodon cold target replayed source initializer')
    script_bytes = private(context['selectedSocialScriptsFile'], 65536)
    script = json.loads(script_bytes)
    config_bytes = private(context['selectedSocialBridgeConfigFile'], 65536)
    config = json.loads(config_bytes)
    need(digest(script_bytes) == context['selectedSocialScriptsSha256'] and
         digest(config_bytes) == context['selectedSocialBridgeConfigSha256'] and
         set(script) == {'schemaVersion', 'generation', 'versions', 'imageManifestSha256', 'renderedSha256'} and
         script['schemaVersion'] == config['schemaVersion'] == 1 and
         script['generation'] == config['generation'] == generation and
         script['versions'] == config['versions'] ==
            ['mastodon-4.7.4', 'sidekiq-8.1.6', 'sidekiq-unique-jobs-8.1.0', 'sidekiq-scheduler-6.0.2'] and
         script['imageManifestSha256'] == config['imageManifestSha256'] and
         script['imageManifestSha256'] == members['mastodon']['imageId'] and
         config['renderedScriptsFileSha256'] == digest(script_bytes) and
         1 <= len(script['renderedSha256']) <= 64 and
         all(re.fullmatch('[a-f0-9]{40}', key) and HEX.fullmatch(value)
             for key, value in script['renderedSha256'].items()),
         'Selected r9 rendered Redis script closure or bridge configuration changed')
    live = inspect(context['mastodonContainerId'])
    need(live['Name'].lstrip('/') == 'p0v3-live-' + name + '-mastodon' and
         live['Image'].removeprefix('sha256:') == members['mastodon']['imageId'] and
         live['Config']['Labels']['io.p0v3.private-deployment'] == name and
         live['Config']['Labels']['io.p0v3.runtime-fingerprint'] == context['manifest']['runtimeFingerprint'] and
         live['State']['Running'] is True and live['State']['Pid'] > 1 and
         not live['HostConfig'].get('PortBindings'))
    client = inspect(context['restrictedClientContainerId'])
    net = 'p0v3-live-' + name + '-qualification-web'
    native_file = (Path('/mnt/media/p0-v3/release-generations') / generation /
                   'qualification-client' / invocation['invocationId'] / 'native.json')
    need(Path(context['qualificationClientNativeFile']) == native_file)
    native = json.loads(private(native_file))
    need(client['Name'].lstrip('/') == 'p0v3-qc-' + generation + '-' + invocation['invocationId'] and
         client['State']['Running'] is True and client['State']['Pid'] > 1 and
         native['containerId'] == client['Id'] and native['pid'] == client['State']['Pid'] and
         native['clientIp'] == client['NetworkSettings']['Networks'][net]['IPAddress'] and
         os.readlink('/proc/' + str(native['pid']) + '/ns/net') == 'net:[' + str(native['netnsInode']) + ']' and
         set(client['NetworkSettings']['Networks']) == {net} and
         client['Config']['Labels']['io.p0v3.private-deployment'] == name and
         client['HostConfig']['NetworkMode'] != 'host' and not client['HostConfig'].get('PortBindings'))
    redis_bridge = inspect(context['mastodonRedisBridgeContainerId'])
    need(redis_bridge['Name'].lstrip('/') == 'p0v3-live-' + name + '-mastodon-redis-bridge' and
         redis_bridge['Image'].removeprefix('sha256:') == members['mastodon-redis-bridge']['imageId'] and
         redis_bridge['State']['Running'] is True and redis_bridge['State']['Pid'] > 1 and
         redis_bridge['Config']['Labels']['io.p0v3.runtime-fingerprint'] == context['manifest']['runtimeFingerprint'])
    caddy = inspect(context['caddyContainerId'])
    need(caddy['Name'].lstrip('/') == 'p0v3-live-' + name + '-caddy' and
         caddy['Image'].removeprefix('sha256:') == members['caddy']['imageId'] and
         caddy['Config']['Labels']['io.p0v3.private-deployment'] == name and
         caddy['NetworkSettings']['Networks'][net]['IPAddress'] == context['hostTls']['address'])
    tls = context['hostTls']
    need(tls['originalHost'] == HOST and tls['port'] == 443 and HEX.fullmatch(tls['leafSha256']) and
         digest(private(tls['caFile'])) == tls['caSha256'])
    revision_file = Path(context['certificateRevisionFile'])
    revision_bytes = private(revision_file, 65536)
    revision = json.loads(revision_bytes)
    need(revision_file == (Path('/mnt/media/p0-v3/release-generations') / generation /
         'credential-revisions/public' / (revision['revisionId'] + '.json')) and
         digest(revision_bytes) == context['certificateRevisionSha256'] and
         revision['schemaVersion'] == 1 and revision['kind'] == 'ACME_PUBLIC' and
         revision['generation'] == generation and revision['bundleSha256'] == context['bundleSha256'] and
         revision['host'] == HOST and revision['leafDerSha256'] == tls['leafSha256'] and
         revision['acmeDirectory'] == 'https://acme-v02.api.letsencrypt.org/directory' and
         revision['notBeforeEpochSeconds'] <= time.time() < revision['notAfterEpochSeconds'],
         'Controller-owned public ACME social revision missing or changed')
    native_observation = revision['nativeObservation']
    need(native_observation['path'] == str(revision_file.parent / 'observations' /
          (revision['revisionId'] + '.json')) and
         digest(private(native_observation['path'], 65536)) == native_observation['sha256'] and
         json.loads(private(native_observation['path'], 65536))['tlsObservedLeafDerSha256'] == tls['leafSha256'])
    return {'sourceGenerationId': generation, 'sourceDeployment': name,
            'sourceRecipeSha256': context['manifest']['sha256'], 'sourceContainerId': live['Id'],
            'clientPid': client['State']['Pid'], 'clientContainerId': client['Id'],
            'caddyIp': tls['address'], 'originalLeafSha256': tls['leafSha256'],
            'originalCertificateRevisionSha256': digest(revision_bytes),
            'runtimeFingerprint': context['manifest']['runtimeFingerprint'],
            'renderedScriptDigests': script['renderedSha256'],
            'scriptImageManifestSha256': script['imageManifestSha256']}


def child_http():
    query = json.loads(sys.stdin.buffer.read(1048577))
    need(query['host'] == HOST and query['port'] == 443 and
         query['method'] in ('GET', 'POST') and
         (query['path'].startswith('/api/v1/') or query['path'] == '/api/v2/media' or
          (query['method'] == 'GET' and query['path'].startswith('/system/'))))
    need(len(query['path']) <= 2048 and HEX.fullmatch(query['leafSha256']) and
         re.fullmatch(r'[0-9.]{7,15}', query['address']))
    tls = ssl.create_default_context(cadata=query['caPem'])
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(HOST, 443, timeout=25, context=tls)
    connection._create_connection = lambda _address, timeout, *_rest, **_kw: socket.create_connection((query['address'], 443), timeout)
    try:
        connection.connect()
        need(digest(connection.sock.getpeercert(binary_form=True)) == query['leafSha256'],
             'Original Caddy social leaf changed')
        headers = {'User-Agent': 'p0v3-original-social', 'Accept': 'application/json'}
        if query.get('token'):
            headers['Authorization'] = 'Bearer ' + query['token']
        if query.get('contentType'):
            headers['Content-Type'] = query['contentType']
        body = base64.b64decode(query['body']) if query.get('body') else None
        connection.request(query['method'], query['path'], body=body, headers=headers)
        response = connection.getresponse()
        if query.get('stream'):
            need(query['method'] == 'GET' and query['path'] == '/api/v1/streaming/user')
            def sse_line():
                line = b''
                for _ in range(65536):
                    char = response.read(1)
                    need(char, 'Original authenticated SSE closed unexpectedly')
                    line += char
                    if char == b'\n':
                        return line
                raise ValueError('Oversized original SSE frame')
            first = sse_line() if response.status == 200 else b''
            if response.status == 200:
                need(response.getheader('Content-Type', '').startswith('text/event-stream') and
                     first.startswith(b':'), 'Mastodon HTTP SSE did not open an authorized stream')
            print(json.dumps({'status': response.status, 'stream': bool(first)}, separators=(',', ':')), flush=True)
            if response.status == 200 and query.get('awaitEvent'):
                deadline = time.monotonic() + 40
                event = None
                while time.monotonic() < deadline:
                    line = sse_line()
                    if line.startswith(b'event: '):
                        event = line[7:].strip().decode('ascii')
                    if line.startswith(b'data: ') and event == 'update':
                        item = json.loads(line[6:])
                        print(json.dumps({'event': 'update', 'statusId': item['id'],
                                          'accountId': item['account']['id']}, separators=(',', ':')), flush=True)
                        break
        else:
            data = response.read(1048577)
            need(len(data) <= 1048576)
            sys.stdout.write(json.dumps({'status': response.status,
                                         'body': base64.b64encode(data).decode()}, separators=(',', ':')))
    finally:
        connection.close()


def api(identity, context, method, path, token=None, body=None, content_type=None):
    need(method in ('GET', 'POST') and
         (path.startswith('/api/v1/') or path == '/api/v2/media' or
          (method == 'GET' and path.startswith('/system/'))) and
         not ('..' in path or '//' in path or '?' in path) and len(path) <= 400)
    query = {'host': HOST, 'port': 443, 'method': method, 'path': path,
             'address': identity['caddyIp'], 'caPem': private(context['caFile']).decode(),
             'leafSha256': context['sourceLeafSha256'], 'token': token,
             'body': base64.b64encode(body).decode() if body is not None else None,
             'contentType': content_type}
    cmd = ['/usr/bin/python3', str(Path(__file__).resolve()), '--child-http']
    result = subprocess.run(cmd, input=json.dumps(query).encode(), capture_output=True, timeout=35,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
    need(result.returncode == 0 and len(result.stdout) <= 2 * 1048576,
         'Uncertain social effect; attempted operation MUST NOT be retried')
    response = json.loads(result.stdout)
    return response['status'], base64.b64decode(response['body'])


def stream(identity, context, token, wait_for_event, expected_status=200):
    query = {'host': HOST, 'port': 443, 'method': 'GET', 'path': '/api/v1/streaming/user',
             'address': identity['caddyIp'], 'caPem': private(context['caFile']).decode(),
             'leafSha256': context['sourceLeafSha256'], 'token': token, 'stream': True,
             'awaitEvent': wait_for_event}
    cmd = ['/usr/bin/python3', str(Path(__file__).resolve()), '--child-http']
    child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL,
                             env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
    try:
        child.stdin.write(json.dumps(query).encode()); child.stdin.close()
        need(select.select([child.stdout], [], [], 20)[0], 'Original SSE handshake timed out')
        line = child.stdout.readline(2049)
        need(len(line) < 2049)
        result = json.loads(line)
        need(result['status'] == expected_status and result['stream'] is (expected_status == 200),
             'Original scoped OAuth SSE authorization/denial was not observed')
        return child
    except BaseException:
        child.terminate()
        child.wait(timeout=5)
        raise


def selection(context, identity):
    """Read ORIGINAL 47 token/account IDs, never construct new account credentials."""
    custody = json.loads(private(context['originalRssTokensFile']))
    rows = custody['accounts']
    need(custody['schemaVersion'] == 1 and custody['publicationEnabled'] is False and
         len(rows) == 47 and len({row['account'] for row in rows}) == 47)
    observed_rows = []
    for row in sorted(rows, key=lambda item: item['account']):
        need(re.fullmatch(r'rss_[a-z0-9_]{1,23}', row['account']) and
             re.fullmatch(r'[0-9]+', row['accountId']) and row['token'] and
             len(row['token']) <= 256)
        code, payload = api(identity, context, 'GET', '/api/v1/accounts/verify_credentials', row['token'])
        need(code == 200)
        result = json.loads(payload)
        need(result['id'] == row['accountId'] and result['username'] == row['account'] and
             result['bot'] is True and result['acct'] == row['account'])
        observed_rows.append({'account': row['account'], 'id': result['id'],
                              'feedId': row['feedId'], 'pack': row['pack'],
                              'tokenSha256': digest(row['token'].encode())})
    return digest(json.dumps(observed_rows, sort_keys=True, separators=(',', ':')).encode())


def execute(request):
    need(request['schemaVersion'] == 1)
    invocation, context = request['invocation'], request['context']
    phase = invocation['binding']['phase']
    need(invocation['serviceId'] == 'mastodon' and invocation['surface'] == 'HEADLESS' and
         invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow' and
         phase in ('INSTALL', 'RESTORE') and set(invocation['requiredAssertions']) ==
         NATIVE | (RESTORE if phase == 'RESTORE' else set()))
    out = Path(request['artifactDirectory'])
    need(out.is_absolute() and out.resolve() == out and out.is_dir() and
         stat.S_IMODE(out.stat().st_mode) == 0o700 and out.stat().st_uid == os.getuid())
    original = request['sourceOracle']
    need((original is not None) == (phase == 'RESTORE'))
    if phase == 'RESTORE':
        from a08_collaboration import startup
        from social_phase_client import startup_request
        startup(startup_request(request), original, {'mastodon-db-init', 'mastodon-db-migrate',
                'mastodon-fresh-users', 'mastodon-rss-feature', 'mastodon-db-finalize',
                'mastodon-bridge-journal-init'})
    identity = observed(invocation, context, phase)
    owners = json.loads(private(context['originalSocialCustodyFile']))
    need(set(owners) == {'owner', 'reader'} and
         all(set(item) == {'id', 'token'} and item['token'] for item in owners.values()) and
         owners['owner']['id'] != owners['reader']['id'])
    census = selection(context, identity)
    account = {}
    for who in ('owner', 'reader'):
        status, payload = api(identity, context, 'GET', '/api/v1/accounts/verify_credentials', owners[who]['token'])
        need(status == 200)
        item = json.loads(payload)
        need(item['id'] == owners[who]['id'] and item['username'] == who)
        account[who] = item['id']
    # A claimed read-only token is not a substitute for an intent: if its denial
    # fails, the attempted status is uncertain and must never be submitted again.
    if phase == 'INSTALL':
        save(out / 'social-reader-denial.intent.json', {'generationId': identity['sourceGenerationId'],
            'invocationId': invocation['invocationId'], 'readerId': account['reader'],
            'bodySha256': digest(b'status=forbidden')})
        status, denied = api(identity, context, 'POST', '/api/v1/statuses', owners['reader']['token'],
                             b'status=forbidden', 'application/x-www-form-urlencoded')
        need(status == 403, 'Reader write scope or denial changed')
    status, denied = api(identity, context, 'GET', '/api/v1/accounts/verify_credentials')
    need(status == 401, 'Anonymous account authorization succeeded')
    denied_stream = stream(identity, context, None, False, expected_status=401)
    need(denied_stream.wait(timeout=5) == 0, 'Anonymous social streaming returned a live session')
    reader_stream = stream(identity, context, owners['reader']['token'], False)
    reader_stream.terminate(); reader_stream.wait(timeout=5)
    if phase == 'INSTALL':
        need(re.fullmatch(r'case-[0-9a-f-]{36}', invocation['invocationId']))
        media_bytes = private(context['originalSocialMediaFile'], 262144)
        need(media_bytes.startswith(b'\x89PNG\r\n\x1a\n') and
             digest(media_bytes) == context['originalSocialMediaSha256'],
             'Original source media fixture is not a pinned PNG')
        boundary = 'P0V3' + digest(invocation['invocationId'].encode())[:24]
        multipart = (('--' + boundary + '\r\nContent-Disposition: form-data; name="file"; '
                      'filename="original.png"\r\nContent-Type: image/png\r\n\r\n').encode() +
                     media_bytes + ('\r\n--' + boundary + '--\r\n').encode())
        save(out / 'social-media-intent.json', {'generationId': identity['sourceGenerationId'],
            'invocationId': invocation['invocationId'], 'ownerId': account['owner'],
            'mediaSha256': digest(media_bytes), 'wireSha256': digest(multipart)})
        status, payload = api(identity, context, 'POST', '/api/v2/media', owners['owner']['token'],
                              multipart, 'multipart/form-data; boundary=' + boundary)
        need(status in (200, 202), 'Unknown original social media acceptance; do not retry')
        media = json.loads(payload)
        need(re.fullmatch(r'[0-9]+', media['id']))
        # Polls are read-only; NEVER repeat the uncertain media POST.
        for attempt in range(15):
            status, payload = api(identity, context, 'GET', '/api/v1/media/' + media['id'], owners['owner']['token'])
            if status == 200 and json.loads(payload).get('url'):
                media = json.loads(payload)
                break
            need(status in (200, 206), 'Original media processing failed or changed identity')
            time.sleep(1)
        media_uri = urlsplit(media.get('url') or '')
        need(media_uri.scheme == 'https' and media_uri.hostname == HOST and
             media_uri.port in (None, 443) and media_uri.path.startswith('/system/') and
             not (media_uri.query or media_uri.fragment or '..' in media_uri.path),
             'Original Mastodon uploaded media escaped the exact approved origin')
        media_path = media_uri.path
        status, media_readback = api(identity, context, 'GET', media_path, owners['owner']['token'])
        need(status == 200 and digest(media_readback) == digest(media_bytes),
             'Original uploaded media bytes were not actually read back')
        message = 'Original private social ' + digest(invocation['invocationId'].encode())[:18]
        # Direct/no mention: no federation, no recipient; one journalled write.
        content = urlencode({'status': message, 'visibility': 'direct', 'media_ids[]': media['id']}).encode()
        intent = {'generationId': identity['sourceGenerationId'], 'invocationId': invocation['invocationId'],
                  'ownerId': account['owner'], 'original47Sha256': census,
                  'mediaId': media['id'], 'bodySha256': digest(content)}
        save(out / 'social-status-intent.json', intent)
        owner_stream = stream(identity, context, owners['owner']['token'], True)
        try:
            status, payload = api(identity, context, 'POST', '/api/v1/statuses', owners['owner']['token'],
                                  content, 'application/x-www-form-urlencoded')
            need(status == 200, 'Unknown original social status acceptance; do not retry')
            posted = json.loads(payload)
            need(posted['account']['id'] == account['owner'] and posted['visibility'] == 'direct' and
                 posted['content'] and re.fullmatch(r'[0-9]+', posted['id']) and
                 len(posted['media_attachments']) == 1 and
                 posted['media_attachments'][0]['id'] == media['id'])
            need(select.select([owner_stream.stdout], [], [], 45)[0],
                 'No original OAuth streaming status frame was received')
            frame = json.loads(owner_stream.stdout.readline(2049))
            need(frame == {'event': 'update', 'statusId': posted['id'], 'accountId': account['owner']},
                 'Original OAuth streaming message belonged to a foreign account/status')
        finally:
            owner_stream.terminate()
            owner_stream.wait(timeout=5)
        oracle = dict(identity, original47Sha256=census, ownerId=account['owner'],
                      readerId=account['reader'], statusId=posted['id'], mediaId=media['id'],
                      mediaPath=media_path, mediaSha256=digest(media_bytes),
                      streamEventSha256=digest(json.dumps(frame, sort_keys=True).encode()),
                      statusText=message, textSha256=digest(posted['content'].encode()),
                      statusIntentSha256=digest(content))
        original_file = Path(context['originalSocialOracleFile'])
        from social_phase_client import local
        need(original_file.is_absolute() and local(original_file).parent == out / 'owner-proofs')
        save(original_file, oracle)
    else:
        need(original == json.loads(private(context['originalSocialOracleFile'])) and
             identity['sourceGenerationId'] != original['sourceGenerationId'] and
             original['original47Sha256'] == census and original['ownerId'] == account['owner'] and
             original['readerId'] == account['reader'] and
             identity['renderedScriptDigests'] == original['renderedScriptDigests'] and
             identity['scriptImageManifestSha256'] == original['scriptImageManifestSha256'] and
             original['originalLeafSha256'] == context['sourceLeafSha256'] and
             original['sourceDeployment'] == original['sourceGenerationId'] + '-v2' and
             original['clientContainerId'] != identity['clientContainerId'])
        # C1 supplies typed source-held/import/isolated-private-running/initializer
        # proof before *any* network call; QClient cannot inspect host Podman or
        # read source generation paths. Never regenerate the original oracle.
        oracle = original
    code, payload = api(identity, context, 'GET', '/api/v1/statuses/' + oracle['statusId'], owners['owner']['token'])
    need(code == 200)
    item = json.loads(payload)
    need(item['id'] == oracle['statusId'] and item['account']['id'] == oracle['ownerId'] and
         item['visibility'] == 'direct' and oracle['statusText'] in item['content'] and
         digest(item['content'].encode()) == oracle['textSha256'])
    code, denied = api(identity, context, 'GET', '/api/v1/statuses/' + oracle['statusId'], owners['reader']['token'])
    need(code in (403, 404) and oracle['statusId'].encode() not in denied,
         'Original private status readable by unauthorized reader')
    need(len(item['media_attachments']) == 1 and
         item['media_attachments'][0]['id'] == oracle['mediaId'],
         'Original media ownership was changed during cold import')
    source_media = private(context['originalSocialMediaFile'], 262144)
    code, media = api(identity, context, 'GET', oracle['mediaPath'], owners['owner']['token'])
    need(code == 200 and digest(media) == oracle['mediaSha256'] == digest(source_media),
         'Original uploaded PNG bytes changed after social recovery')
    evidence = out / 'mastodon-original-native.json'
    artifacts = {evidence.name: save(evidence, {'ownerId': oracle['ownerId'],
                 'readerId': oracle['readerId'], 'statusId': oracle['statusId'],
                 'mediaSha256': oracle['mediaSha256'], 'original47Sha256': oracle['original47Sha256']})}
    if phase == 'INSTALL':
        for name in ('social-reader-denial.intent.json', 'social-media-intent.json', 'social-status-intent.json'):
            artifacts[name] = digest(private(out / name))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(NATIVE | (RESTORE if phase == 'RESTORE' else set()))},
            'artifacts': artifacts, 'oracle': oracle}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request')
    parser.add_argument('--result')
    parser.add_argument('--child-http', action='store_true')
    args = parser.parse_args()
    if args.child_http:
        child_http()
        return
    need(args.request and args.result)
    result = execute(json.loads(private(args.request)))
    save(args.result, result)


if __name__ == '__main__':
    main()

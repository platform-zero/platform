#!/usr/bin/env python3
"""Read-only native adapter for all nine pinned RSS packs. Never sends statuses or approves content."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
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


def save(path, value):
    directory(path.parent)
    data = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return sha(data)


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


def command(executable, args, success=True):
    result = subprocess.run([executable, *args], capture_output=True, timeout=1800,
        env={'JAVA_HOME': '/usr/lib/jvm/java-21-openjdk-amd64', 'PATH': '/usr/bin:/bin',
             'JAVA_OPTS': '-Xms32m -Xmx256m', 'LANG': 'C.UTF-8', 'HOME': str(Path.home())})
    assert len(result.stdout) <= 4194304 and len(result.stderr) <= 4194304
    assert (result.returncode == 0) == success, 'Native RSS command failed or forbidden publication unexpectedly succeeded'
    if not success:
        assert result.returncode == 1 and b'Active RSS requires an enrolled release-bound schedule' in result.stderr, \
            'Expected explicit publication-authority denial, not an unrelated CLI failure'
    return result.stdout


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def account(origin, token, ca_file):
    parsed = urllib.parse.urlsplit(origin)
    assert parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password
    assert parsed.path in ('', '/') and not parsed.query and not parsed.fragment
    assert re.fullmatch(r'[A-Za-z0-9_.-]{20,256}', token)
    tls = ssl.create_default_context(cafile=str(ca_file))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=tls))
    request = urllib.request.Request(origin.rstrip('/') + '/api/v1/accounts/verify_credentials',
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
    try:
        with opener.open(request, timeout=30) as response:
            body = response.read(2097153)
            assert len(body) <= 2097152
            return response.status, json.loads(body)
    except urllib.error.HTTPError as error:
        # Denial is a native HTTP authorization response, never a timeout/TLS failure relabelled as denial.
        return error.code, None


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


def execute(request):
    assert request['schemaVersion'] == 1
    invocation = request['invocation']; binding = invocation['binding']; context = request['context']
    target = invocation['serviceId']; assert target.startswith('rss-pack-')
    pack = target[len('rss-pack-'):]; assert pack in PACKS
    assert invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE'
    generation = binding['generationId']; assert re.fullmatch(r'q-[a-f0-9]{12}', generation)
    restoring = binding['phase'] == 'RESTORE'; assert binding['phase'] in ('INSTALL', 'RESTORE')
    source = request['sourceOracle']
    assert (source is not None) == restoring
    fixture_id = source['fixtureId'] if restoring else invocation['invocationId']
    assert re.fullmatch(r'[a-zA-Z0-9_-]{1,128}', fixture_id)
    generation_root = GENERATIONS / generation
    fixtures = generation_root / 'rss-qualification'
    directory(generation_root); directory(fixtures)
    fixture = fixtures / fixture_id
    if not restoring:
        fixture.mkdir(mode=0o700)  # CREATE_NEW; an interrupted install cannot silently regenerate its oracle.
    directory(fixture)
    executable = controller(context['controllerSha256'])
    state = fixture / 'state'; original = fixture / 'feed-items.json'
    if not restoring:
        command(executable, ['rss', 'initialize', str(state)])
    else:
        assert source['originalGeneration'] != generation
        directory(state)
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
    origin = request['url']; token_root = Path(context['tokenDirectory']); directory(token_root)
    ca = Path(context['caFile']); assert sha(private(ca)) == context['caSha256']
    assert account(origin, 'invalid-synthetic-bearer-not-a-real-token', ca)[0] in (401, 403)
    for row in observed['feeds']:
        expected = row['feed']['account']
        token = private(token_root / (expected + '.token')).decode().strip()
        code, identity = account(origin, token, ca)
        assert code == 200 and identity['acct'] == expected and identity['bot'] is True
        assert re.fullmatch(r'[0-9]{1,32}', identity['id']) and identity['statuses_count'] == 0
        accounts.append({'account': expected, 'id': identity['id'], 'statuses': identity['statuses_count']})
    assert len({row['id'] for row in accounts}) == len(accounts)
    # Exercise the native publication boundary and no-network restore path; neither may rewrite checkpoints.
    command(executable, ['rss', 'poll', 'active', str(state), origin, str(token_root)], success=False)
    command(executable, ['rss', 'poll', 'restoring', str(state)])
    assert private(state / 'rss-state.json') == checkpoint
    oracle = {'fixtureId': fixture_id, 'originalGeneration': generation, 'pack': pack, 'observation': observed, 'accounts': accounts}
    if restoring:
        oracle['originalGeneration'] = source['originalGeneration']
        assert oracle == source, 'Recovered original RSS fixture/account/checkpoint differs'
    supported = {'pack-membership', 'account-binding', 'attribution', 'checkpoint-preservation', 'first-poll-silence', 'authorization-denial'}
    if restoring:
        supported |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    required = set(invocation['requiredAssertions']); assert required <= supported
    artifact = Path(request['artifactDirectory']) / 'rss-pack-observation.json'
    digest = save(artifact, {'observation': observed, 'accounts': accounts, 'generationAudit': audit})
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'assertions': {key: True for key in sorted(required)},
            'artifacts': {artifact.name: digest}, 'oracle': oracle}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--result', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    result = execute(json.loads(private(args.request)))
    save(args.result, result)


if __name__ == '__main__':
    main()

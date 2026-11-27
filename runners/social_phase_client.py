"""Selected r9 social HTTP inside the already-admitted, one-use QClient.

No sudo, host Podman, nsenter, host generation mount or public DNS path.
The owner admits /case, source CA, exact predecessor files, image and nft before entry.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before native effects')
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat

HASH = re.compile(r'[a-f0-9]{64}\Z')
HOST = 'social.datamancy.net'


def need(condition, reason='Selected social client input missing'):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def local(path):
    """Translate only an owner-copy inside THIS case; predecessors are exact mounts."""
    path = Path(path)
    need(path.is_absolute() and path == path.absolute() and '..' not in path.parts)
    fields = (os.environ.get('P0V3_CASE_ID'), os.environ.get('P0V3_CASE_JOURNEY'),
              os.environ.get('P0V3_CASE_SURFACE', '').lower(), os.environ.get('P0V3_CASE_VARIANT', '').lower())
    case = '--'.join(fields) if all(fields) else None
    if case and path.parent.name == 'owner-proofs' and path.parent.parent.name == case:
        return Path('/case/owner-proofs') / path.name
    return path


def private(path, maximum=1048576):
    file = local(path)
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
             info.st_uid == os.getuid() and info.st_nlink == 1 and 0 < info.st_size <= maximum,
             'Social original file must be a bounded private native input')
        data = os.read(fd, maximum + 1)
        need(len(data) == info.st_size, 'Changed private original bytes')
        return data
    finally:
        os.close(fd)


def startup_request(request):
    """Map owner-copied proof files into /case before the shared typed restore check."""
    context = request['context'].copy()
    for field in ('restoreStartupReceiptFile', 'sourceOracleFile'):
        context[field] = str(local(context[field]))
    return dict(request, context=context)


def admitted(request, manifest):
    invocation = request['invocation']; context = request['context']
    need(Path(request['artifactDirectory']) == Path('/case') and
         os.environ.get('P0V3_QCLIENT_INVOCATION_ID') == invocation['invocationId'] and
         os.environ.get('P0V3_CASE_ID') == 'mastodon' and
         os.environ.get('P0V3_CASE_PHASE') == invocation['binding']['phase'] and
         os.environ.get('P0V3_CASE_JOURNEY') == invocation['journey'] and
         os.environ.get('P0V3_CASE_SURFACE') == invocation['surface'] and
         os.environ.get('P0V3_CASE_VARIANT') == invocation['variant'],
         'Selected social case did not enter a matching one-use QClient')
    gate_raw = private('/case/qualification-client-gate.json', 65536)
    gate = json.loads(gate_raw)
    need(set(gate) == {'invocationId', 'requestSha256', 'nativeContainerId', 'policySha256'} and
         gate['invocationId'] == invocation['invocationId'] and
         gate['nativeContainerId'] == os.environ.get('P0V3_QCLIENT_CONTAINER_ID') and
         sha(gate_raw) == os.environ.get('P0V3_QCLIENT_GATE_SHA256') and
         all(HASH.fullmatch(gate[key]) for key in ('requestSha256', 'nativeContainerId', 'policySha256')),
         'Owner QClient policy gate differs from sealed original case')
    tls = context['caFile']; ca = private(tls, 65536)
    need(str(local(tls)) == '/run/secrets/source-ca.pem' and sha(ca) == context['caSha256'] and
         HASH.fullmatch(context['sourceLeafSha256']), 'Private social selected CA or leaf changed')
    address = socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM)
    need(len(address) == 1 and address[0][0] == socket.AF_INET and
         ipaddress.ip_address(address[0][4][0]).is_private and
         not ipaddress.ip_address(address[0][4][0]).is_loopback,
         'Original host did not resolve to one private QClient Caddy endpoint')
    graph = context['selectedR9Graph']; binding = manifest['fragmentBinding']
    need(set(graph) == {'indexSha256', 'manifestSha256'} and
         all(HASH.fullmatch(item) for item in graph.values()) and
         binding['recipe'] == context['canonicalRecipe'] == 'canonical-shared-core-v3' and
         binding['phase'] == invocation['binding']['phase'] and
         binding['resources']['fragments/v3/canonical/r9/index.yaml'] == graph['indexSha256'] and
         binding['resources']['fragments/v3/canonical/r9/manifest.yaml'] == graph['manifestSha256'] and
         manifest['name'] == invocation['binding']['generationId'] + '-v2' and
         manifest['store'] == 'CANONICAL_V2', 'Selected social r9 manifest changed')
    scripts_bytes = private(context['selectedSocialScriptsFile'], 65536)
    config_bytes = private(context['selectedSocialBridgeConfigFile'], 65536)
    scripts = json.loads(scripts_bytes); config = json.loads(config_bytes)
    members = {item['id']: item for item in manifest['processes']}
    need({'mastodon', 'streaming', 'sidekiq', 'mastodon-redis-bridge', 'caddy'} <= set(members) and
         (invocation['binding']['phase'] == 'INSTALL' or
          not any(item.get('oneShot', False) for item in members.values())) and
         sha(scripts_bytes) == context['selectedSocialScriptsSha256'] == config['renderedScriptsFileSha256'] and
         sha(config_bytes) == context['selectedSocialBridgeConfigSha256'] and
         scripts['generation'] == config['generation'] == invocation['binding']['generationId'] and
         scripts['versions'] == config['versions'] ==
            ['mastodon-4.7.4', 'sidekiq-8.1.6', 'sidekiq-unique-jobs-8.1.0', 'sidekiq-scheduler-6.0.2'] and
         scripts['imageManifestSha256'] == config['imageManifestSha256'] == members['mastodon']['imageId'] and
         1 <= len(scripts['renderedSha256']) <= 64 and
         all(re.fullmatch('[a-f0-9]{40}', key) and HASH.fullmatch(value)
             for key, value in scripts['renderedSha256'].items()), 'Actual selected Redis script closure changed')
    return {'sourceGenerationId': invocation['binding']['generationId'],
            'sourceDeployment': manifest['name'],
            'sourceRecipeSha256': context['manifest']['sha256'],
            'originalLeafSha256': context['sourceLeafSha256'],
            'renderedScriptDigests': scripts['renderedSha256'],
            'scriptImageManifestSha256': scripts['imageManifestSha256'],
            'clientContainerId': gate['nativeContainerId'],
            'caddyIp': address[0][4][0], 'gateSha256': sha(gate_raw)}

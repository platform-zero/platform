"""Pinned restricted native browser client for A10 social/groupware cases.

Only the adapter's own Java probe is admitted; neither a callback Boolean nor a
caller-provided shell command authorizes an original-host browser observation.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports/effects')
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import struct
import time
import xml.etree.ElementTree as ET

HEX = re.compile(r'[a-f0-9]{64}\Z')


def need(value, message='Original A10 browser observation unavailable'):
    if not value:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path, size=1048576):
    file = Path(path)
    need(file.is_absolute() and file.resolve() == file)
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= size)
        data = source.read(size + 1)
        need(len(data) == info.st_size)
        return data


def tool(record):
    need(isinstance(record, dict) and set(record) == {'path', 'sha256'} and
         isinstance(record['sha256'], str) and HEX.fullmatch(record['sha256']))
    file = Path(record['path'])
    need(file.is_absolute() and file.resolve() == file and file.is_file() and not file.is_symlink() and
         digest(file.read_bytes()) == record['sha256'], 'A10 probe/tool source changed')
    return str(file)


def save(path, value):
    file = Path(path)
    content = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    need(file.is_absolute() and file.parent.is_dir() and
         file.parent.stat().st_uid == os.getuid() and stat.S_IMODE(file.parent.stat().st_mode) == 0o700)
    fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as target:
        target.write(content); target.flush(); os.fsync(target.fileno())
    directory = os.open(file.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(content)


def client_gate(request, identity):
    """One-use A13 native QClient policy bound to THIS exact case and running netns.

    A case-authored success flag or a standalone Caddy/netns is not an admission.
    Controller retains policy/client/source locks through isolation and teardown.
    """
    invocation = request['invocation']; context = request['context']
    generation = invocation['binding']['generationId']
    root = Path(request['artifactDirectory'])
    journal = (Path('/mnt/media/p0-v3/release-generations') / generation /
               'qualification-client' / invocation['invocationId'])
    need(Path(context['qualificationClientNativeFile']) == journal / 'native.json' and
         root.is_absolute() and root.resolve() == root)
    native = json.loads(private(journal / 'native.json', 65536))
    policy_bytes = private(journal / 'turn-policy.json', 65536)
    policy = json.loads(policy_bytes)
    intent = json.loads(private(journal / 'intent.json', 65536))
    gate = json.loads(private(root / 'qualification-client-gate.json', 65536))
    need(set(gate) == {'invocationId', 'requestSha256', 'nativeContainerId', 'policySha256'} and
         gate['invocationId'] == invocation['invocationId'] and
         gate['requestSha256'] == intent['requestSha256'] and HEX.fullmatch(gate['requestSha256']) and
         gate['nativeContainerId'] == native['containerId'] == identity['clientContainerId'] and
         native['pid'] == identity['clientPid'] and native['netnsInode'] > 1 and
         policy['operation'].startswith('qc-') and
         policy['generationId'] == generation and policy['invocationId'] == invocation['invocationId'] and
         policy['clientNetwork'] == 'qualification-web' and
         policy['containerId'] == native['containerId'] and
         policy['containerPid'] == native['pid'] and
         policy['containerNetnsInode'] == native['netnsInode'] and
         policy['caddyClientIp'] == identity['caddyIp'] and
         gate['policySha256'] == digest(policy_bytes) and
         os.readlink('/proc/' + str(native['pid']) + '/ns/net') ==
            'net:[' + str(native['netnsInode']) + ']',
         'A13 case gate or native client policy does not own this original A10 case')
    return {'gateSha256': digest(private(root / 'qualification-client-gate.json', 65536)),
            'policySha256': gate['policySha256'], 'nativeSha256': digest(private(journal / 'native.json', 65536))}


def case(request, service):
    need(request['schemaVersion'] == 1)
    invocation, context = request['invocation'], request['context']
    phase = invocation['binding']['phase']
    root = Path(request['artifactDirectory'])
    need(invocation['serviceId'] == service and invocation['surface'] == 'WEB' and
         invocation['journey'] == 'workflow' and invocation['variant'] == 'BROWSER' and
         phase in ('INSTALL', 'RESTORE') and re.fullmatch(r'case-[0-9a-f-]{36}', invocation['invocationId']) and
         root.is_absolute() and root.resolve() == root and root.is_dir() and
         root.stat().st_uid == os.getuid() and stat.S_IMODE(root.stat().st_mode) == 0o700 and
         (request['sourceOracle'] is not None) == (phase == 'RESTORE'))
    return invocation, context, phase, root

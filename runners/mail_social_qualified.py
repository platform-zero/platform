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


def installed_official(android, root, package, apk_sha256, signer_sha256):
    """Inspect the exact APK installed IN the selected official Android guest.

    A package label, downloaded file alone or caller-authored hash does not prove
    installed bytes/signature. Pins are reviewed constants in the A10 adapter.
    """
    need(re.fullmatch(r'[a-z][a-z0-9_.]{4,100}', package) and
         android['packageName'] == package and
         HEX.fullmatch(apk_sha256) and HEX.fullmatch(signer_sha256))
    paths = device(android, 'shell', 'pm', 'path', package).decode().strip().splitlines()
    need(len(paths) == 1 and re.fullmatch(r'package:/data/app/[a-zA-Z0-9_./=-]+/base.apk', paths[0]),
         'Official original Android APK path absent or split')
    path = paths[0][len('package:'):]
    native = device(android, 'shell', 'sha256sum', path).decode().strip().split()
    need(len(native) == 2 and native == [apk_sha256, path],
         'Installed original Android APK differs from the approved hash')
    temporary = Path(root) / (package + '-installed.tmp.apk')
    need(not temporary.exists() and not temporary.is_symlink())
    try:
        pulled = subprocess.run([tool({'path': android['adb'], 'sha256': android['adbSha256']}),
            '-s', android['serial'], 'pull', path, str(temporary)], capture_output=True, timeout=120,
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        need(pulled.returncode == 0 and temporary.is_file() and not temporary.is_symlink() and
             1024 <= temporary.stat().st_size <= 256 * 1024 * 1024)
        temporary.chmod(0o600)
        with temporary.open('rb') as archive:
            need(hashlib.file_digest(archive, 'sha256').hexdigest() == apk_sha256)
        apksigner = tool({'path': android['apksigner'], 'sha256': android['apksignerSha256']})
        signed = subprocess.run([apksigner, 'verify', '--print-certs', str(temporary)],
                                capture_output=True, timeout=40,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        need(signed.returncode == 0 and len(signed.stdout) < 32768)
        certs = re.findall(rb'Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})', signed.stdout)
        need(len(certs) == 1 and certs[0].decode().lower() == signer_sha256,
             'Installed official Android app signer changed')
    finally:
        if temporary.is_file() and not temporary.is_symlink():
            temporary.unlink()  # Only our transient case-owned APK copy, never guest state.
    return {'package': package, 'apkSha256': apk_sha256, 'signerSha256': signer_sha256}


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


def device(android, *args, input_data=None, timeout=30):
    need(re.fullmatch(r'emulator-[0-9]{4,5}', android['serial']) and
         tool({'path': android['adb'], 'sha256': android['adbSha256']}) == android['adb'])
    result = subprocess.run([android['adb'], '-s', android['serial'], *args],
                            input=input_data, capture_output=True, timeout=timeout,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    need(result.returncode == 0 and len(result.stdout) <= 16 * 1024 * 1024 and
         len(result.stderr) <= 4096, 'Official Android guest command failed')
    return result.stdout


def ui(android):
    text = device(android, 'shell', 'uiautomator', 'dump', '/dev/stdout').decode('utf-8', 'strict')
    need('<?xml' in text and len(text) < 1048576)
    return list(ET.fromstring(text[text.index('<?xml'):]).iter('node'))


def visible(android, pattern):
    return any(re.search(pattern, ' '.join(filter(None, (item.attrib.get('text', ''),
                        item.attrib.get('content-desc', '')))), re.I) for item in ui(android))


def tap(android, *patterns):
    matches = []
    for node in ui(android):
        label = ' '.join(filter(None, (node.attrib.get('text', ''), node.attrib.get('content-desc', ''))))
        if node.attrib.get('clickable') == 'true' and any(re.fullmatch(pattern, label, re.I) for pattern in patterns):
            matches.append(node)
    need(len(matches) == 1, 'Official Android UI control is absent or ambiguous')
    bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', matches[0].attrib.get('bounds', ''))
    need(bounds is not None)
    x1, y1, x2, y2 = map(int, bounds.groups())
    need(0 <= x1 < x2 <= 1600 and 0 <= y1 < y2 <= 3400)
    device(android, 'shell', 'input', 'tap', str((x1 + x2) // 2), str((y1 + y2) // 2))


def type_public(android, value):
    need(re.fullmatch(r'[a-zA-Z0-9.:/@_-]{1,160}', value))
    device(android, 'shell', 'input', 'text', value)


def type_secret(android, secret):
    need(re.fullmatch(r'[a-zA-Z0-9]{8,128}', secret))
    shell = '''IFS= read -r secret || exit 1
      while [ -n "$secret" ]; do
        c=${secret%${secret#?}}; secret=${secret#?}
        case "$c" in [a-zA-Z0-9]) input text "$c" || exit 1;; *) exit 1;; esac
      done'''
    need(not device(android, 'shell', 'sh', '-c', shell,
                    input_data=(secret + '\n').encode(), timeout=150),
         'Android secret input leaked unexpected output')


def screenshot(android, destination):
    data = device(android, 'exec-out', 'screencap', '-p')
    need(data.startswith(b'\x89PNG\r\n\x1a\n') and len(data) in range(1024, 16 * 1024 * 1024))
    width, height = struct.unpack('>II', data[16:24])
    need(320 <= width <= 1600 and 480 <= height <= 3400)
    return save(destination, data)


def browser(context, client_pid, request, probe_sha256, root):
    java = tool(context['tools']['java']); chromium = tool(context['tools']['chromium'])
    probe = tool(context['tools']['probe'])
    need(context['tools']['probe']['sha256'] == probe_sha256 and
         client_pid > 1 and re.fullmatch(r'/[a-zA-Z0-9_./-]{1,240}', probe))
    jars = [tool(item) for item in context['tools']['jars']]
    need(len(jars) == 4 and len(set(jars)) == 4)
    need(request['browser'] == chromium and request['directory'] == str(root) and
         request['mode'] == 'canonical')
    cmd = ['/usr/bin/sudo', '-n', '/usr/bin/nsenter', '--target=' + str(client_pid), '--net',
           '--setuid=' + str(os.getuid()), '--setgid=' + str(os.getgid()), java,
           '-Djava.io.tmpdir=' + request['directory'], '--class-path', ':'.join(jars), probe]
    result = subprocess.run(cmd, input=json.dumps(request, separators=(',', ':')).encode(),
                            capture_output=True, timeout=360,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD': '1'})
    need(result.returncode == 0 and 0 < len(result.stdout) <= 8192,
         'Actual pinned Java browser observation failed; never accept callback success')
    return json.loads(result.stdout)

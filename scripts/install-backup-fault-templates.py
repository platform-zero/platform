#!/usr/bin/env python3
"""One-use, controller-pinned backup-fault *template* source publisher.

No daemon-reload, enable, start, timer or fixture is performed here. A separately
reviewed necessary reload must revalidate all 134 q07 units before loading these
installed bytes; installation alone is never a live template ACK.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess

if not __debug__:
    raise RuntimeError('Optimized Python would disable template safety assertions')

spec = importlib.util.spec_from_file_location('private_boot', Path(__file__).with_name('install-private-boot-units.py'))
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
SUPERVISION = Path('/mnt/media/p0-v3/runtime-supervision')
RECEIPTS = Path('/mnt/media/p0-v3/image-acquisition-receipts')
SYSTEMD = Path('/etc/systemd/system')
AUTHORITY = Path('/mnt/media/p0-v3/release-trust/backup-fault-template-install-v1.json')
Q07_PIN = '64e009e6e3d6aee09decec304017d94a6b4d840a9d1f7016f16e964cbea561a3'
SHA = re.compile(r'[a-f0-9]{64}\Z')


def render(controller_sha, user_id):
    assert SHA.fullmatch(controller_sha) and type(user_id) is int and 1 <= user_id <= 65534
    executable = SUPERVISION / 'releases' / controller_sha / 'bin/p0-v3-platform'
    stem = 'p0v3-backup-fault-' + controller_sha
    guard = stem + '@.service'
    alert = 'p0v3-backup-fault-alert-' + controller_sha + '@.service'
    assert len(guard) + 1 + 24 + 1 + 64 < 255
    def service(operation, failure):
        return ('# Managed by p0v3-qualification-backup-fault-template-v1; no timer or backup.\n'
            '[Unit]\nDescription=Isolated backup inventory guard %i\n'
            'RequiresMountsFor=/mnt/media/p0-v3 /run/p0-v3-release-runtime\n'
            'After=apparmor.service\n'
            + ('OnFailure=' + alert.replace('@.service', '@%i.service') if failure else '') + '\n'
            '[Service]\nType=oneshot\nUser=' + str(user_id) + '\nUMask=0077\n'
            'Environment=JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64\n'
            'Environment="JAVA_OPTS=-Xms32m -Xmx512m"\n'
            'ExecStart=' + str(executable) + ' release ' + operation + ' %i\n'
            'TimeoutStartSec=120\nTimeoutStopSec=30\nKillMode=process\nRestart=no\n'
            'StandardOutput=journal\nStandardError=journal\n').encode('ascii')
    guard_bytes = service('backup-schedule-fault-guard-instance', True)
    alert_bytes = service('backup-schedule-fault-alert-instance', False)
    return {guard: guard_bytes, alert: alert_bytes}


def original_controller(sha, supervision=SUPERVISION):
    assert SHA.fullmatch(sha)
    release = supervision / 'releases' / sha
    for parent in (supervision, release.parent, release, release / 'bin', release / 'lib'):
        info = parent.lstat()
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755
        assert parent.resolve() == parent
    descriptor = release / 'controller.json'
    raw = descriptor.read_bytes()
    assert 0 < len(raw) <= 1048576 and hashlib.sha256(raw).hexdigest() == sha
    assert boot.same_root_file(descriptor, raw, 0o644)
    entries = json.loads(raw)
    assert isinstance(entries, dict) and len(entries) in range(2, 2049) and 'bin/p0-v3-platform' in entries
    assert any(p.startswith('lib/') and p.endswith('.jar') for p in entries)
    assert json.dumps(entries, sort_keys=True, separators=(',', ':')).encode() == raw
    observed = set()
    for path in release.rglob('*'):
        relative = path.relative_to(release).as_posix()
        info = path.lstat()
        assert not stat.S_ISLNK(info.st_mode)
        if stat.S_ISDIR(info.st_mode):
            assert relative in {'bin', 'lib'} and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755
            continue
        assert stat.S_ISREG(info.st_mode) and (relative == 'controller.json' or
            re.fullmatch(r'(bin|lib)/[A-Za-z0-9_.-]+', relative))
        observed.add(relative)
    assert observed == set(entries) | {'controller.json'}
    for name, item in entries.items():
        assert re.fullmatch(r'(bin|lib)/[A-Za-z0-9_.-]+', name) and set(item) == {'mode', 'sha256'}
        expected_mode = 0o755 if name == 'bin/p0-v3-platform' else 0o644
        assert item['mode'] == expected_mode and SHA.fullmatch(item['sha256'])
        path = release / name
        assert path.stat().st_size in range(1, 268435457)
        assert boot.same_root_file(path, path.read_bytes(), expected_mode)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == item['sha256']
    return release


def reviewed_install_authority(controller_sha):
    parent = AUTHORITY.parent
    for directory in (parent,):
        info = directory.lstat()
        assert directory.resolve() == directory and stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755
    info = AUTHORITY.lstat()
    assert AUTHORITY.resolve() == AUTHORITY and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o644
    raw = AUTHORITY.read_bytes()
    assert 0 < len(raw) <= 4096
    record = json.loads(raw)
    assert set(record) == {'schemaVersion', 'scope', 'controllerSha256', 'q07DispositionSha256'} and \
        record['schemaVersion'] == 1 and record['scope'] == 'EXACT_NECESSARY_RELOAD_REVIEW_NO_AUTO_RELOAD' and \
        record['controllerSha256'] == controller_sha and record['q07DispositionSha256'] == Q07_PIN
    return hashlib.sha256(raw).hexdigest()


def save_new(path, data):
    assert 0 < len(data) <= 1048576
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
        out.write(data); out.flush(); os.fsync(out.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


# Fixed root copier: no arbitrary unit target, replacement or ambient shell.
ROOT_COPY = '''import hashlib, os, pathlib, re, stat, sys
source, target, expected, controller = sys.argv[1:]
assert re.fullmatch(r'[a-f0-9]{64}', controller)
root = pathlib.Path('/etc/systemd/system')
assert pathlib.Path(target).parent == root
names = {'p0v3-backup-fault-' + controller + '@.service',
         'p0v3-backup-fault-alert-' + controller + '@.service'}
assert pathlib.Path(target).name in names
info = root.lstat()
assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755
assert not os.path.exists(target) and not os.path.islink(target)
src = pathlib.Path(source); info = src.lstat()
assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == int(os.environ['SUDO_UID']) and stat.S_IMODE(info.st_mode) == 0o600
data = src.read_bytes(); assert 0 < len(data) < 8192 and hashlib.sha256(data).hexdigest() == expected
fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
with os.fdopen(fd, 'wb') as out:
    out.write(data); out.flush(); os.fsync(out.fileno())
dirfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try: os.fsync(dirfd)
finally: os.close(dirfd)
'''


def stage(controller_sha, receipts=RECEIPTS, supervision=SUPERVISION, systemd=SYSTEMD):
    assert 1 <= os.getuid() <= 65534 and SHA.fullmatch(controller_sha)
    assert systemd == SYSTEMD, 'No arbitrary systemd target permitted'
    original_controller(controller_sha, supervision)
    authority_sha = reviewed_install_authority(controller_sha)
    names = render(controller_sha, os.getuid())
    info = receipts.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
    info = systemd.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755
    receipt = receipts / ('backup-fault-template-' + controller_sha[:16])
    assert not receipt.exists() and not receipt.is_symlink() and all(
        not (systemd / name).exists() and not (systemd / name).is_symlink() for name in names)
    receipt.mkdir(mode=0o700)
    save_new(receipt / 'stage.intent.json', json.dumps({'schemaVersion': 1, 'controllerSha256': controller_sha,
        'unitHashes': {name: hashlib.sha256(data).hexdigest() for name, data in names.items()},
        'scope': 'DISABLED_TEMPLATES_NO_RELOAD', 'reviewedInstallAuthoritySha256': authority_sha},
        sort_keys=True).encode())
    def command(ordinal, args):
        prefix = receipt / ('command-%04d' % ordinal)
        save_new(prefix.with_suffix('.intent.json'), json.dumps({'schemaVersion': 1, 'ordinal': ordinal,
            'kind': ('fresh-persisted-q07-readonly' if ordinal == 0 else
                     'root-copy' if ordinal <= 2 else 'systemd-analyze-verify')}, sort_keys=True).encode())
        try:
            returned = subprocess.run(args, capture_output=True, timeout=90)
        except Exception:
            save_new(prefix.with_suffix('.uncertain.json'), b'{"status":"UNKNOWN","replayForbidden":true}')
            raise
        output = returned.stdout + returned.stderr
        save_new(prefix.with_suffix('.ack.json'), json.dumps({'schemaVersion': 1, 'ordinal': ordinal,
            'actualExit': returned.returncode, 'outputSha256': hashlib.sha256(output).hexdigest(),
            'outputBytes': len(output)}, sort_keys=True).encode())
        assert len(output) <= 65536 and returned.returncode == 0, 'Template command failed; preserve actual exit ACK'
    # This new readback does not itself reload systemd. The later necessary reload
    # requires its OWN fresh all-134 q07 revalidation under that separate authority.
    command(0, [str(supervision / 'releases' / controller_sha / 'bin/p0-v3-platform'),
        'release', 'qualification-acquisition-readonly-q07'])
    for number, (name, data) in enumerate(names.items(), 1):
        source = receipt / ('source-%d.service' % number)
        save_new(source, data)
        command(number, ['sudo', '-n', '/usr/bin/python3', '-I', '-c', ROOT_COPY,
            str(source), str(systemd / name), hashlib.sha256(data).hexdigest(), controller_sha])
        assert boot.same_root_file(systemd / name, data, 0o644)
    command(3, ['sudo', '-n', 'systemd-analyze', 'verify'] + [str(systemd / name) for name in names])
    assert all(boot.same_root_file(systemd / name, data, 0o644) for name, data in names.items())
    save_new(receipt / 'stage.result.json', json.dumps({'schemaVersion': 1, 'controllerSha256': controller_sha,
        'installedBytes': True, 'managerReloaded': False, 'unitsEnabled': False,
        'instanceStarted': False}, sort_keys=True).encode())
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controller-sha', required=True)
    args = parser.parse_args()
    stage(args.controller_sha)

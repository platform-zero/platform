#!/usr/bin/env python3
"""Invocation-bound real installed-scheduler/retention adapter; never repairs unknown outcomes.

Requires explicitly enrolled, inactive timers on the bound disposable generation, an eligible
fresh due slot, and >=2 independently functionally verified points before retention. No fake
success when these prerequisites are absent. Starting a TIMER (not the job) exercises its real
OnActiveSec path. A scoped integrity fault intentionally leaves the daily schedule failed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

BASE = Path('/mnt/media/p0-v3/release-generations')
ASSERTIONS = {'scheduled-capture', 'scheduled-functional-restore', 'retention-protection', 'failure-alert', 'source-resume', 'authorization-denial'}
RESTORE_ASSERTIONS = ASSERTIONS | {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path):
    path = Path(path)
    info = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISREG(info.st_mode) and
            info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and
            0 < info.st_size <= 4 * 1024 * 1024, 'unsafe private record')
    return path.read_bytes()


def write(path, value):
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    return digest(data)


def pinned_controller(path, expected):
    path = Path(path)
    require(re.fullmatch(r'[a-f0-9]{64}', expected), 'invalid controller digest')
    root = Path('/mnt/media/p0-v3/runtime-supervision/releases') / expected
    require(path == root / 'bin/p0-v3-platform', 'foreign controller')
    descriptor = root / 'controller.json'
    require(descriptor.resolve() == descriptor and descriptor.stat().st_uid == 0 and descriptor.stat().st_mode & 0o777 == 0o644,
            'unsafe controller descriptor')
    data = descriptor.read_bytes(); require(digest(data) == expected, 'controller descriptor changed')
    pins = json.loads(data)
    require(set(str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()) == set(pins) | {'controller.json'}, 'undeclared controller files')
    for name, pin in pins.items():
        require(re.fullmatch(r'(bin|lib)/[A-Za-z0-9_.-]+', name), 'unsafe pinned filename')
        file = root / name; info = file.lstat()
        require(file.resolve() == file and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                stat.S_IMODE(info.st_mode) == pin['mode'] and digest(file.read_bytes()) == pin['sha256'], 'controller bytes or mode changed')
    return path


class Runner:
    def __init__(self, artifact, timeout):
        self.artifact = artifact
        self.deadline = time.monotonic() + timeout
        self.artifacts = {}
        self.count = 0

    def record(self, name, value):
        self.artifacts[name] = write(self.artifact / name, value)

    def call(self, args, expected=0):
        self.count += 1
        label = 'command-%04d' % self.count
        self.record(label + '-intent.json', {'argv': [str(x) for x in args], 'automaticReplay': False})
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, 'eight-hour budget exhausted; no resume or retry')
        result = subprocess.run([str(x) for x in args], capture_output=True, timeout=min(remaining, 120),
                                env={'PATH': '/usr/bin:/bin', 'JAVA_HOME': '/usr/lib/jvm/java-21-openjdk-amd64', 'LANG': 'C.UTF-8'})
        self.record(label + '-result.json', {'exitCode': result.returncode, 'stdout': result.stdout.decode(), 'stderr': result.stderr.decode()})
        require(result.returncode == expected, 'native command failed; retained effects are not retried')
        return result.stdout.decode()

    def wait(self, predicate):
        while True:
            require(time.monotonic() < self.deadline, 'scheduler timeout; source resume forbidden')
            value = predicate()
            if value is not None:
                return value
            time.sleep(.2)


def checked_weekly(result, generation, bundle):
    snapshot = result['snapshot']; functional = result['functional']; isolation = result['targetIsolation']
    require(snapshot['generation'] == generation and snapshot['bundleSha256'] == bundle and snapshot['id'] == result['operation'], 'weekly source mismatch')
    require(result['target'] != generation and result['sourceResumed'] is True, 'weekly source not safely resumed')
    require(functional['passed'] is True and functional['operation'] == result['operation'] and functional['target'] == result['target'] and
            functional['targetBundleSha256'] == result['targetBundleSha256'] and functional['snapshotId'] == snapshot['snapshotId'] and
            set(functional['assertions']) == set(result['requiredAssertions']) and bool(result['requiredAssertions']), 'incomplete functional assertions')
    require(isolation['passed'] is True and isolation.get('failureType') is None and isolation['action'] == 'isolate' and
            isolation['bundleSha256'] == result['targetBundleSha256'] and bool(isolation['fences']), 'target isolation missing')


def verify_live_audit(source, target, weekly):
    require(source['id'] == weekly['snapshot']['generation'] and source['bundleSha256'] == weekly['snapshot']['bundleSha256'], 'source audit mismatch')
    require(target['id'] == weekly['target'] and target['bundleSha256'] == weekly['targetBundleSha256'], 'target audit mismatch')
    require(source['members'] and target['members'], 'empty runtime census')
    for member in source['members']:
        require(member.get('maintenanceId') is None and member['statuses'], 'source still fenced')
        require(all(s['state'] == 'running' or s['state'] in {'completed', 'exited'} and s['exitCode'] == 0 for s in member['statuses']), 'source not resumed')
        require(any(s['state'] == 'running' for s in member['statuses']), 'source has no running daemon')
    fences = weekly['targetIsolation']['fences']
    require({m['name'] for m in target['members']} == set(fences), 'incomplete target isolation census')
    for member in target['members']:
        require(member.get('maintenanceId') == fences[member['name']] and member['statuses'] and
                all(s['state'] == 'exited' and s['exitCode'] in {0, 143} for s in member['statuses']), 'target isolation not live')


def exercise(request, runner, base=BASE):
    invocation = request['invocation']; context = request['context']; binding = invocation['binding']
    require(request['schemaVersion'] == 1 and invocation['serviceId'] == 'backup-restore' and invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE', 'wrong adapter target')
    required = RESTORE_ASSERTIONS if binding['phase'] == 'RESTORE' else ASSERTIONS
    require(set(invocation['requiredAssertions']) == required, 'unsupported or incomplete assertion set')
    generation = binding['generationId']; require(re.fullmatch(r'q-[a-f0-9]{12}', generation), 'invalid generation')
    require(context['generation'] == generation and context.get('allowScheduleIntegrityFault') is True, 'explicit disposable integrity-fault authority required')
    bundle_hash = context['bundleSha256']; require(re.fullmatch(r'[a-f0-9]{64}', bundle_hash), 'invalid bundle')
    source_root = base / generation
    bundle_data = private(source_root / 'bundle.json'); require(digest(bundle_data) == bundle_hash, 'source bundle changed')
    bundle = json.loads(bundle_data)
    candidate = bundle['request'].get('releaseCandidateSha256') or bundle['request']['candidateSha256']
    candidate_fields = ('implementationSha256', 'artifactsSha256', 'configurationSha256', 'acceptanceSha256', 'sitePolicySha256')
    require(set(binding['candidate']) == set(candidate_fields), 'incomplete candidate identity')
    candidate_digest = digest(json.dumps({key: binding['candidate'][key] for key in candidate_fields}, separators=(',', ':')).encode())
    require(candidate == candidate_digest, 'candidate mismatch')
    cli = pinned_controller(context['controller'], context['controllerSha256'])
    if binding['phase'] == 'RESTORE':
        require(bundle.get('recoverySourceKopia') is not None and all(not process['oneShot'] for member in bundle['members']
                for process in member['spec']['processes']), 'recovery must use initializer-free imported definitions')
        imported = json.loads(private(source_root / 'stage.result.json'))
        require(imported['action'] == 'restore-import' and imported['passed'] and imported.get('failureType') is None and
                imported['bundleSha256'] == bundle_hash, 'missing original completed import')
        runner.record('bootstrap-not-replayed.json', {'bundleSha256': bundle_hash, 'import': imported,
                                                     'initializerProcessIds': [], 'originalSnapshot': bundle['recoverySourceKopia']})
    calendars = {'backup-schedule': '*-*-* 03:00:00 UTC', 'weekly-restore': 'Sun *-*-* 04:00:00 UTC'}
    records = {}
    # Do not manually invoke a tick to fabricate installed-timer evidence.
    for schedule, calendar in calendars.items():
        root = source_root / schedule
        expected = context['dailyBindingSha256' if schedule == 'backup-schedule' else 'weeklyBindingSha256']
        binding_data = private(root / 'binding.json'); require(digest(binding_data) == expected, 'enrollment binding mismatch')
        enrolled = json.loads(binding_data); source = enrolled if schedule == 'backup-schedule' else enrolled['source']
        require(source['generation'] == generation and source['bundleSha256'] == bundle_hash and source['controllerSha256'] == context['controllerSha256'], 'foreign schedule source')
        name = ('p0v3-backup-' if schedule == 'backup-schedule' else 'p0v3-weekly-restore-') + generation
        unit = runner.call(['systemctl', 'cat', name + '.timer'])
        require('OnCalendar=' + calendar in unit and 'OnActiveSec=5s' in unit and 'Persistent=true' in unit, 'wrong installed calendar')
        service = runner.call(['systemctl', 'cat', name + '.service'])
        operation = 'backup-schedule-tick' if schedule == 'backup-schedule' else 'weekly-restore-tick'
        require(f'ExecStart={cli} release {operation} {generation} {expected}' in service and 'TimeoutStartSec=28800' in service and
                'Restart=no' in service and 'ExecStop=' not in service, 'unsafe installed job')
        require(runner.call(['systemctl', 'is-active', name + '.timer'], expected=3).strip() == 'inactive', 'fresh inactive timer required')
        before = set((root / 'slots').glob('*/intent.json')) if (root / 'slots').exists() else set()
        require(not (root / 'failure.alert').exists(), 'prior failure is not replay authority')
        # Foreign operation authority must fail before allocating even an intent.
        denied_binding = ('0' if expected[0] != '0' else '1') + expected[1:]
        runner.call([cli, 'release', operation, generation, denied_binding], expected=1)
        require(before == (set((root / 'slots').glob('*/intent.json')) if (root / 'slots').exists() else set()), 'denied authority caused effects')
        runner.call(['sudo', '-n', 'systemctl', 'start', name + '.timer'])
        def completed():
            require(not (root / 'failure.alert').exists(), 'installed scheduler failed; no retry')
            new = set((root / 'slots').glob('*/intent.json')) - before
            require(len(new) <= 1, 'unbounded scheduler catch-up')
            if not new:
                return None
            result = next(iter(new)).parent / 'result.json'
            if not result.exists():
                return None
            return json.loads(private(result))
        result = runner.wait(completed)
        runner.wait(lambda: True if runner.call(['systemctl', 'show', name + '.service', '-p', 'ActiveState', '--value']).strip() == 'inactive' else None)
        require(runner.call(['systemctl', 'show', name + '.service', '-p', 'Result', '--value']).strip() == 'success', 'service not successful')
        native_id = runner.call(['systemctl', 'show', name + '.service', '-p', 'InvocationID', '--value']).strip()
        require(re.fullmatch(r'[a-f0-9]{32}', native_id), 'missing real systemd invocation')
        runner.record(schedule + '-observed.json', {'systemdInvocation': native_id, 'result': result})
        runner.call(['sudo', '-n', 'systemctl', 'stop', name + '.timer'])
        records[schedule] = result
    backup = records['backup-schedule']
    require(backup['slot']['bindingSha256'] == context['dailyBindingSha256'] and backup.get('failureType') is None and
            backup['backup']['passed'] and backup['backup']['sourceResumed'], 'scheduled capture failed')
    weekly = records['weekly-restore']; checked_weekly(weekly, generation, bundle_hash)
    source = json.loads(runner.call([cli, 'release', 'generation-audit', generation, bundle_hash]).splitlines()[0])
    target = json.loads(runner.call([cli, 'release', 'generation-audit', weekly['target'], weekly['targetBundleSha256']]).splitlines()[0])
    verify_live_audit(source, target, weekly)
    runner.record('live-isolation-and-resume.json', {'source': source, 'target': target})
    # Real actuator refuses fewer than two independently verified points; no synthesized readiness.
    operation = 'r-' + digest(invocation['invocationId'].encode())[:12]
    retention = json.loads(runner.call([cli, 'release', 'generation-kopia-retain', context['inventory'], generation, bundle_hash, operation]).splitlines()[0])
    plan = retention['plan']; require(plan['id'] == operation and plan['generation'] == generation and len(plan['retain']) >= 2 and
                                     weekly['snapshot']['snapshotId'] in plan['retain'], 'retention failed mandatory protection')
    native = source_root / 'kopia-store' / ('retention-' + operation)
    before = json.loads(private(native / 'before.native.json')); after = json.loads(private(native / 'after.native.json'))
    require({s['id'] for s in before} - {s['id'] for s in after} == set(plan['delete']) and
            set(plan['retain']) <= {s['id'] for s in after}, 'native deletion differs from protected plan')
    runner.record('retention-native-readback.json', {'result': retention, 'before': before, 'after': after})
    # Explicit private-copy integrity fault. Never change original inventory, source state or old intents.
    root = source_root / 'backup-schedule'; copy = root / 'inventory.json'; old = private(copy)
    slots = {str(p): digest(private(p)) for p in (root / 'slots').glob('*/*.json')}
    runner.record('integrity-fault-intent.json', {'generation': generation, 'beforeSha256': digest(old), 'afterSha256': digest(old + b'\n')})
    fd = os.open(copy, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    with os.fdopen(fd, 'ab') as stream:
        stream.write(b'\n'); stream.flush(); os.fsync(stream.fileno())
    runner.call(['sudo', '-n', 'systemctl', 'start', 'p0v3-backup-' + generation + '.service'], expected=1)
    runner.wait(lambda: True if (root / 'failure.alert').exists() else None)
    require(private(root / 'failure.alert').decode() == context['dailyBindingSha256'], 'failure alert mismatch')
    require(slots == {str(p): digest(private(p)) for p in (root / 'slots').glob('*/*.json')}, 'integrity failure allocated another slot')
    runner.call([cli, 'release', 'backup-schedule-tick', generation, context['dailyBindingSha256']], expected=1)
    oracle = {'candidateSha256': candidate, 'dailyUtc': '03:00', 'weeklyUtc': 'Sun 04:00', 'dailyRetention': 7,
              'weeklyRetention': 4, 'minimumFunctionalPoints': 2, 'sourceResumeRequiresTargetIsolation': True}
    if binding['phase'] == 'RESTORE':
        require(request['sourceOracle'] == oracle, 'restored schedule policy differs from independent original oracle')
    else:
        require(binding['phase'] == 'INSTALL' and request.get('sourceOracle') is None, 'invalid phase or borrowed oracle')
    return oracle


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args(); os.umask(0o077)
    request = json.loads(private(Path(args.request)))
    artifact = Path(request['artifactDirectory'])
    require(artifact.is_absolute() and artifact.resolve() == artifact and artifact.is_dir() and artifact.stat().st_uid == os.getuid() and stat.S_IMODE(artifact.stat().st_mode) == 0o700,
            'unsafe artifact directory')
    result = Path(args.result); require(result.parent == artifact and not result.exists(), 'result must be new and invocation-owned')
    timeout = int(request['context'].get('timeoutSeconds', 240))
    require(1 <= timeout <= 1740, 'adapter budget must fit admitted outer case timeout; timer budget is independent')
    runner = Runner(artifact, timeout)
    oracle = exercise(request, runner)
    write(result, {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
                   'assertions': {name: True for name in request['invocation']['requiredAssertions']}, 'artifacts': runner.artifacts, 'oracle': oracle})


if __name__ == '__main__':
    main()

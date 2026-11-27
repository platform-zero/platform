#!/usr/bin/env python3
"""Invocation-bound real installed-scheduler/retention adapter; never repairs unknown outcomes.

Requires explicitly enrolled, inactive timers on the selected generation, an eligible
fresh due slot, and >=2 independently functionally verified points before retention. No fake
success when these prerequisites are absent. Starting a TIMER (not the job) exercises its real
OnActiveSec path. The separate owner-issued fixture alone retains an integrity failure.
"""
import sys
if sys.flags.optimize:
    raise SystemExit("optimized Python is refused before imports or effects")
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


# Match CandidateIdentity's declaration order and QualificationEvidence.json's
# encodeDefaults=true serialization. The release generation binds the entire
# identity, including the local-only credential and offsite-custody policy.
CANDIDATE_FIELDS = ('implementationSha256', 'artifactsSha256', 'configurationSha256',
                    'acceptanceSha256', 'sitePolicySha256', 'qualificationScope',
                    'temporaryCredentialPolicy', 'independentOffsiteCustodyVerified',
                    'offsiteCustodyStatus')


def candidate_sha256(candidate):
    require(isinstance(candidate, dict) and tuple(candidate) == CANDIDATE_FIELDS,
            'candidate must have the exact serialized Kotlin identity fields and order')
    require(all(isinstance(candidate[key], str) and re.fullmatch(r'[a-f0-9]{64}', candidate[key])
                for key in CANDIDATE_FIELDS[:5]), 'invalid candidate content digest')
    require(candidate['qualificationScope'] == 'LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE' and
            candidate['temporaryCredentialPolicy'] == 'AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED' and
            candidate['independentOffsiteCustodyVerified'] is False and
            candidate['offsiteCustodyStatus'] == 'DEFERRED_UNVERIFIED',
            'unsupported candidate policy or offsite claim')
    return digest(json.dumps(candidate, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode())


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


def checked_weekly(result, generation, bundle, base):
    snapshot = result['snapshot']; functional = result['functional']; isolation = result['targetIsolation']
    require(snapshot['generation'] == generation and snapshot['bundleSha256'] == bundle and snapshot['id'] == result['operation'], 'weekly source mismatch')
    require(result['target'] != generation and result['sourceResumed'] is True, 'weekly source not safely resumed')
    require(functional['passed'] is True and functional['operation'] == result['operation'] and functional['target'] == result['target'] and
            functional['targetBundleSha256'] == result['targetBundleSha256'] and functional['snapshotId'] == snapshot['snapshotId'] and
            set(functional['assertions']) == set(result['requiredAssertions']) and bool(result['requiredAssertions']), 'incomplete functional assertions')
    require(isolation['passed'] is True and isolation.get('failureType') is None and isolation['action'] == 'isolate' and
            isolation['bundleSha256'] == result['targetBundleSha256'] and bool(isolation['fences']), 'target isolation missing')
    operation = result['operation']; source = base / generation / 'backups' / operation
    expected = source / 'completion.proof.json'
    receipt = result.get('nativeCompletion')
    require(receipt and receipt['record']['path'] == str(expected), 'missing locked native completion receipt')
    proof_bytes = private(expected)
    proof = json.loads(proof_bytes)
    require(receipt['record']['sha256'] == digest(proof_bytes) and receipt['proof'] == proof, 'native completion record changed')
    require(proof['access'] == {'generation': generation, 'operation': operation, 'bundleSha256': bundle} and
            json.loads(private(source / 'resume.verified.json')) == proof['access'] and
            proof['heldSha256'] == digest(private(source / 'held.json')) and
            proof['sourceResultSha256'] == digest(private(source / 'result.json')) and
            proof['resumeAuthoritySha256'] == digest(private(source / 'resume.authority.json')) and
            proof['snapshotId'] == snapshot['snapshotId'] and proof['target'] == result['target'] and
            proof['targetBundleSha256'] == result['targetBundleSha256'] and
            proof['targetFences'] == isolation['fences'] and
            {member['name'] for member in proof['targetObservations']} == set(isolation['fences']) and
            proof['sourceObservations'], 'native completion lacks source/target evidence')
    resumed = json.loads(private(source / 'result.json'))
    require(resumed['access'] == proof['access'] and resumed['snapshot'] == snapshot and
            resumed['passed'] is True and resumed['sourceResumed'] is True and
            resumed.get('failureType') is None, 'original source resume record mismatches weekly proof')
    four = result.get('completionProof')
    require(four and four['heldSha256'] == proof['heldSha256'] and
            four['sourceResumeResultSha256'] == proof['sourceResultSha256'] and
            four['sourceResumeAuthoritySha256'] == proof['resumeAuthoritySha256'] and
            four['targetIsolationSha256'] == digest(private(base / result['target'] / 'isolate.result.json')),
            'weekly receipt differs from original native isolation journal')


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


def exercise_fault_fixture(context, invocation, runner, base, cli):
    case_binding = invocation['binding']
    fixture_id = context['faultFixtureId']; expected = context['faultFixtureBindingSha256']
    require(re.fullmatch(r'[a-f0-9]{24}', fixture_id) and re.fullmatch(r'[a-f0-9]{64}', expected),
            'owner fixture pin missing')
    root = base / 'qualification-schedule-fault' / fixture_id
    raw = private(root / 'binding.json'); require(digest(raw) == expected, 'fixture binding changed')
    bound = json.loads(raw)
    require(set(bound) == {'schemaVersion','purpose','fixtureId','invocationId','generation',
            'bundleSha256','candidateSha256','controllerSha256','inventorySha256',
            'selectedDailyBindingSha256','userId'} and
            bound['schemaVersion'] == 1 and bound['purpose'] == 'INTEGRITY_FAULT_ONLY' and
            bound['fixtureId'] == fixture_id and bound['invocationId'] == invocation['invocationId'] and
            bound['generation'] == case_binding['generationId'] and
            bound['bundleSha256'] == context['bundleSha256'] and
            bound['candidateSha256'] == candidate_sha256(case_binding['candidate']) and
            bound['controllerSha256'] == context['controllerSha256'] and
            bound['selectedDailyBindingSha256'] == context['dailyBindingSha256'] and
            bound['userId'] == os.getuid(), 'foreign or unowned fixture')
    # C1 is the ONLY fault writer/starter. The adapter reopens immutable owner effects.
    changed = private(root / 'inventory.json')
    require(len(changed) >= 2 and changed.endswith(b'\n') and
            digest(changed[:-1]) == bound['inventorySha256'], 'fixture fault was not exactly one LF')
    declared = json.loads(private(root / 'intent.json'))
    result_bytes = private(root / 'result.json'); result = json.loads(result_bytes)
    expected_result = {'schemaVersion':1,'status':'INVENTORY_SHA_MISMATCH',
            'fixtureId':fixture_id,'bindingSha256':expected,'expectedSha256':bound['inventorySha256'],
            'observedSha256':digest(changed),'beforeSha256':bound['inventorySha256']}
    require(declared == expected_result and result == expected_result and
            not (root / 'slots').exists(), 'native core mismatch guard or slot absent')
    start_bytes = private(root / 'start.intent.json'); start = json.loads(start_bytes)
    owner = json.loads(private(root / 'owner-result.json'))
    token = fixture_id + '-' + expected
    name = 'p0v3-backup-fault-' + bound['controllerSha256']
    guard = name + '@' + token + '.service'
    alert = 'p0v3-backup-fault-alert-' + bound['controllerSha256'] + '@' + token + '.service'
    require(set(start) == {'schemaVersion','fixtureId','bindingSha256','generation','bundleSha256',
            'invocationId','controllerSha256','guardUnit','alertUnit','guardTemplateSha256',
            'alertTemplateSha256','beforeSha256','afterSha256'} and
            start['schemaVersion'] == 1 and start['fixtureId'] == fixture_id and
            start['bindingSha256'] == expected and start['generation'] == bound['generation'] and
            start['bundleSha256'] == bound['bundleSha256'] and
            start['invocationId'] == bound['invocationId'] and
            start['controllerSha256'] == bound['controllerSha256'] and
            start['guardUnit'] == guard and start['alertUnit'] == alert and
            start['beforeSha256'] == bound['inventorySha256'] and
            start['afterSha256'] == digest(changed), 'foreign owner start intent')
    require(set(owner) == {'schemaVersion','status','fixtureId','bindingSha256','generation',
            'bundleSha256','invocationId','controllerSha256','startIntentSha256','guardUnit',
            'alertUnit','guardTemplateSha256','alertTemplateSha256','guardInvocationId',
            'alertInvocationId','guardResultSha256','alertSha256','slotCount'} and
            owner['schemaVersion'] == 1 and owner['status'] == 'INVENTORY_SHA_MISMATCH' and
            all(owner[key] == start[key] for key in ('fixtureId','bindingSha256','generation',
                'bundleSha256','invocationId','controllerSha256','guardUnit','alertUnit',
                'guardTemplateSha256','alertTemplateSha256')) and
            owner['startIntentSha256'] == digest(start_bytes) and
            owner['guardResultSha256'] == digest(result_bytes) and
            owner['alertSha256'] == digest(private(root / 'failure.alert')) and
            private(root / 'failure.alert').decode() == expected and owner['slotCount'] == 0,
            'owner did not retain exact native guard and OnFailure result')
    for template, sha, operation, extra in (
            (name + '@.service',owner['guardTemplateSha256'],'guard',
             'OnFailure=p0v3-backup-fault-alert-' + bound['controllerSha256'] + '@%i.service'),
            ('p0v3-backup-fault-alert-' + bound['controllerSha256'] + '@.service',
             owner['alertTemplateSha256'],'alert','')):
        cat = runner.call(['systemctl','cat',template])
        prefix = '# /etc/systemd/system/' + template + '\n'
        require(cat.startswith(prefix) and digest(cat[len(prefix):].encode()) == sha and
                f'ExecStart={cli} release backup-schedule-fault-{operation}-instance %i' in cat and
                'Restart=no' in cat and 'OnCalendar=' not in cat and
                (not extra or extra in cat), 'changed installed root-owned fault template')
    for unit, wanted, receipt in ((guard,'exit-code','guardInvocationId'),
                                   (alert,'success','alertInvocationId')):
        require(runner.call(['systemctl','show',unit,'-p','Result','--value']).strip() == wanted and
                runner.call(['systemctl','show',unit,'-p','InvocationID','--value']).strip() == owner[receipt] and
                re.fullmatch(r'[a-f0-9]{32}', owner[receipt]), 'changed real systemd invocation')
    require(owner['guardInvocationId'] != owner['alertInvocationId'], 'missing distinct OnFailure')
    runner.record('integrity-fault-observed.json', {'owner':owner,'result':result})


def exercise(request, runner, base=BASE):
    invocation = request['invocation']; context = request['context']; binding = invocation['binding']
    require(request['schemaVersion'] == 1 and invocation['serviceId'] == 'backup-restore' and invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE', 'wrong adapter target')
    required = RESTORE_ASSERTIONS if binding['phase'] == 'RESTORE' else ASSERTIONS
    require(set(invocation['requiredAssertions']) == required, 'unsupported or incomplete assertion set')
    generation = binding['generationId']; require(re.fullmatch(r'q-[a-f0-9]{12}', generation), 'invalid generation')
    require(context['generation'] == generation and context.get('allowScheduleIntegrityFault') is True, 'explicit integrity-fault authority required')
    bundle_hash = context['bundleSha256']; require(re.fullmatch(r'[a-f0-9]{64}', bundle_hash), 'invalid bundle')
    source_root = base / generation
    bundle_data = private(source_root / 'bundle.json'); require(digest(bundle_data) == bundle_hash, 'source bundle changed')
    bundle = json.loads(bundle_data)
    candidate = bundle['request'].get('releaseCandidateSha256') or bundle['request']['candidateSha256']
    require(candidate == candidate_sha256(binding['candidate']), 'candidate mismatch')
    cli = pinned_controller(context['controller'], context['controllerSha256'])
    if binding['phase'] == 'RESTORE':
        require(bundle.get('recoverySourceKopia') is not None and bundle.get('ownership') is None,
                'recovery must bind original imported snapshot without publication authority')
        imported = json.loads(private(source_root / 'stage.result.json'))
        require(imported['action'] == 'restore-import' and imported['passed'] and imported.get('failureType') is None and
                imported['bundleSha256'] == bundle_hash, 'missing original completed import')
        original = bundle['recoverySourceKopia']
        require(original['generation'] != generation and original['bundleSha256'] != bundle_hash,
                'original snapshot identity cannot be rewritten as a new source')
        runner.record('bootstrap-not-replayed.json', {'bundleSha256': bundle_hash, 'import': imported,
                                                     'originalSnapshot': original})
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
    weekly = records['weekly-restore']; checked_weekly(weekly, generation, bundle_hash, base)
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
    # The production daily enrollment is never faulted. Preserve its successful proof.
    selected = source_root / 'backup-schedule'
    selected_inventory = private(selected / 'inventory.json')
    require(digest(selected_inventory) == json.loads(private(selected / 'binding.json'))['inventorySha256'],
            'selected schedule inventory changed')
    selected_slots = {str(p): digest(private(p)) for p in (selected / 'slots').glob('*/*.json')}
    require(not (selected / 'failure.alert').exists(), 'selected schedule alert present')
    exercise_fault_fixture(context, invocation, runner, base, cli)
    require(private(selected / 'inventory.json') == selected_inventory and
            not (selected / 'failure.alert').exists() and
            selected_slots == {str(p): digest(private(p)) for p in (selected / 'slots').glob('*/*.json')},
            'fault modified successful selected schedule')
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

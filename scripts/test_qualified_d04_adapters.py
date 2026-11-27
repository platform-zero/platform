"""Unit-only recovery adapter checks. All subprocesses are mocked; no timers or services run."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('d04_backup_adapter', Path(__file__).resolve().parents[1] / 'runners/backup-restore-native.py')
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class RecoveryAdapterTest(unittest.TestCase):
    def weekly(self):
        return {'operation': 'cap-111111111111', 'target': 'q-222222222222', 'targetBundleSha256': 'b' * 64,
                'snapshot': {'generation': 'q-111111111111', 'bundleSha256': 'a' * 64, 'id': 'cap-111111111111', 'snapshotId': 'c' * 32},
                'sourceResumed': True, 'requiredAssertions': ['fixture:readback'],
                'functional': {'operation': 'cap-111111111111', 'target': 'q-222222222222', 'targetBundleSha256': 'b' * 64,
                               'snapshotId': 'c' * 32, 'assertions': ['fixture:readback'], 'passed': True},
                'targetIsolation': {'passed': True, 'failureType': None, 'action': 'isolate', 'bundleSha256': 'b' * 64,
                                    'fences': {'q-222222222222-core': 'fence'}}}

    def weekly_with_original_proofs(self, base):
        weekly = self.weekly()
        source = base / 'q-111111111111' / 'backups' / weekly['operation']
        target = base / weekly['target']
        source.mkdir(parents=True)
        target.mkdir(parents=True)
        access = {'generation': 'q-111111111111', 'operation': weekly['operation'], 'bundleSha256': 'a' * 64}
        held = ADAPTER.write(source / 'held.json', {'access': access})
        resumed = {'access': access, 'snapshot': weekly['snapshot'], 'passed': True,
                   'sourceResumed': True, 'failureType': None}
        source_result = ADAPTER.write(source / 'result.json', resumed)
        authority = ADAPTER.write(source / 'resume.authority.json', {'access': access})
        ADAPTER.write(source / 'resume.verified.json', access)
        isolation = ADAPTER.write(target / 'isolate.result.json', weekly['targetIsolation'])
        proof = {'access': access, 'heldSha256': held, 'sourceResultSha256': source_result,
                 'resumeAuthoritySha256': authority, 'snapshotId': weekly['snapshot']['snapshotId'],
                 'target': weekly['target'], 'targetBundleSha256': weekly['targetBundleSha256'],
                 'targetFences': weekly['targetIsolation']['fences'],
                 'targetObservations': [{'name': 'q-222222222222-core'}],
                 'sourceObservations': [{'name': 'q-111111111111-core'}]}
        proof_sha = ADAPTER.write(source / 'completion.proof.json', proof)
        weekly['nativeCompletion'] = {'record': {'path': str(source / 'completion.proof.json'),
                                                   'sha256': proof_sha}, 'proof': proof}
        weekly['completionProof'] = {'heldSha256': held, 'sourceResumeResultSha256': source_result,
                                     'sourceResumeAuthoritySha256': authority,
                                     'targetIsolationSha256': isolation}
        return weekly

    def test_functional_evidence_requires_exact_snapshot_assertions_and_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            baseline = self.weekly_with_original_proofs(base)
            ADAPTER.checked_weekly(baseline, 'q-111111111111', 'a' * 64, base)
            for key in ('snapshot', 'assertions', 'target', 'resume', 'isolation',
                        'completion', 'target-observation', 'source-result', 'target-proof'):
                value = copy.deepcopy(baseline)
                if key == 'snapshot': value['functional']['snapshotId'] = 'other'
                if key == 'assertions': value['functional']['assertions'] = []
                if key == 'target': value['functional']['target'] = 'q-111111111111'
                if key == 'resume': value['sourceResumed'] = False
                if key == 'isolation': value['targetIsolation']['passed'] = False
                if key == 'completion': value['nativeCompletion']['record']['sha256'] = '0' * 64
                if key == 'target-observation': value['nativeCompletion']['proof']['targetObservations'] = []
                if key == 'source-result': value['completionProof']['sourceResumeResultSha256'] = '0' * 64
                if key == 'target-proof': value['completionProof']['targetIsolationSha256'] = '0' * 64
                with self.subTest(key=key), self.assertRaises(ValueError):
                    ADAPTER.checked_weekly(value, 'q-111111111111', 'a' * 64, base)

    def test_full_executor_candidate_identity_and_policy_are_bound_before_timer(self):
        # Exact Kotlin CandidateIdentity field order and encodeDefaults=true JSON bytes.
        raw = ('{"implementationSha256":"' + '1' * 64 + '","artifactsSha256":"' + '2' * 64 +
               '","configurationSha256":"' + '3' * 64 + '","acceptanceSha256":"' + '4' * 64 +
               '","sitePolicySha256":"' + '5' * 64 +
               '","qualificationScope":"LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE"' +
               ',"temporaryCredentialPolicy":"AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED"' +
               ',"independentOffsiteCustodyVerified":false,"offsiteCustodyStatus":"DEFERRED_UNVERIFIED"}')
        candidate = json.loads(raw)
        expected = hashlib.sha256(raw.encode()).hexdigest()
        self.assertEqual(expected, ADAPTER.candidate_sha256(candidate))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); generation = 'q-111111111111'
            source = base / generation; source.mkdir()
            bundle = {'request': {'candidateSha256': expected}}
            bundle_sha = ADAPTER.write(source / 'bundle.json', bundle)
            request = {'schemaVersion': 1, 'invocation': {
                'serviceId': 'backup-restore', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                'binding': {'phase': 'INSTALL', 'generationId': generation, 'candidate': candidate},
                'requiredAssertions': sorted(ADAPTER.ASSERTIONS)},
                'context': {'generation': generation, 'allowScheduleIntegrityFault': True,
                            'bundleSha256': bundle_sha, 'controller': '/unissued/owner-controller',
                            'controllerSha256': 'a' * 64}}
            class ReachedController(Exception):
                pass
            with mock.patch.object(ADAPTER, 'pinned_controller', side_effect=ReachedController) as controller:
                with self.assertRaises(ReachedController):
                    ADAPTER.exercise(request, mock.Mock(), base)
                controller.assert_called_once()
                for key, replacement in [('implementationSha256', '0' * 64),
                                         ('qualificationScope', 'NOT_LOCAL'),
                                         ('temporaryCredentialPolicy', 'NEW_PROJECT_KEY'),
                                         ('independentOffsiteCustodyVerified', True),
                                         ('offsiteCustodyStatus', 'ACHIEVED')]:
                    changed = copy.deepcopy(request)
                    changed['invocation']['binding']['candidate'][key] = replacement
                    controller.reset_mock()
                    with self.subTest(key=key), self.assertRaises(ValueError):
                        ADAPTER.exercise(changed, mock.Mock(), base)
                    controller.assert_not_called()
                for key in ('acceptanceSha256', 'qualificationScope', 'offsiteCustodyStatus'):
                    changed = copy.deepcopy(request)
                    del changed['invocation']['binding']['candidate'][key]
                    controller.reset_mock()
                    with self.subTest(missing=key), self.assertRaises(ValueError):
                        ADAPTER.exercise(changed, mock.Mock(), base)
                    controller.assert_not_called()
                changed = copy.deepcopy(request)
                changed['invocation']['binding']['candidate'] = dict(reversed(list(candidate.items())))
                controller.reset_mock()
                with self.assertRaises(ValueError):
                    ADAPTER.exercise(changed, mock.Mock(), base)
                controller.assert_not_called()
                changed = copy.deepcopy(request)
                changed['invocation']['binding']['candidate']['extraPolicy'] = 'invented'
                with self.assertRaises(ValueError):
                    ADAPTER.exercise(changed, mock.Mock(), base)
                controller.assert_not_called()

            # RESTORE's ordinary generation digest may differ; the original
            # releaseCandidateSha256 must still match the full INSTALL identity.
            restored = copy.deepcopy(request)
            restored_generation = 'q-333333333333'
            restored_root = base / restored_generation
            restored_root.mkdir()
            restore_bundle = {'request': {'candidateSha256': 'f' * 64,
                                          'releaseCandidateSha256': expected}}
            restored['invocation']['binding'].update(phase='RESTORE', generationId=restored_generation)
            restored['invocation']['requiredAssertions'] = sorted(ADAPTER.RESTORE_ASSERTIONS)
            restored['context'].update(generation=restored_generation,
                                       bundleSha256=ADAPTER.write(restored_root / 'bundle.json', restore_bundle))
            with mock.patch.object(ADAPTER, 'pinned_controller', side_effect=ReachedController) as controller:
                with self.assertRaises(ReachedController):
                    ADAPTER.exercise(restored, mock.Mock(), base)
                controller.assert_called_once()
                # A generation digest is not a fallback release candidate on RESTORE.
                wrong = copy.deepcopy(restored)
                wrong['invocation']['binding']['candidate']['sitePolicySha256'] = '0' * 64
                controller.reset_mock()
                with self.assertRaises(ValueError):
                    ADAPTER.exercise(wrong, mock.Mock(), base)
                controller.assert_not_called()

    def test_live_isolation_and_source_resume_are_not_inferred_from_result(self):
        source = {'id': 'q-111111111111', 'bundleSha256': 'a' * 64,
                  'members': [{'name': 'q-111111111111-core', 'maintenanceId': None, 'statuses': [{'state': 'running', 'exitCode': 0}]}]}
        target = {'id': 'q-222222222222', 'bundleSha256': 'b' * 64,
                  'members': [{'name': 'q-222222222222-core', 'maintenanceId': 'fence', 'statuses': [{'state': 'exited', 'exitCode': 0}]}]}
        ADAPTER.verify_live_audit(source, target, self.weekly())
        for value in ('running', 'paused', 'created', 'unknown'):
            changed = copy.deepcopy(target); changed['members'][0]['statuses'][0]['state'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                ADAPTER.verify_live_audit(source, changed, self.weekly())
        source['members'][0]['maintenanceId'] = 'retained'
        with self.assertRaises(ValueError): ADAPTER.verify_live_audit(source, target, self.weekly())

    def test_runner_records_intent_before_mocked_process_and_preserves_unknown_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = ADAPTER.Runner(Path(tmp), 30)
            def subprocess_result(*args, **kwargs):
                self.assertTrue((Path(tmp) / 'command-0001-intent.json').exists())
                self.assertNotIn('HOME', kwargs['env'])
                return subprocess.CompletedProcess(args[0], 0, b'native-result', b'')
            with mock.patch.object(ADAPTER.subprocess, 'run', side_effect=subprocess_result):
                self.assertEqual('native-result', runner.call(['unit-only-command']))
            with mock.patch.object(ADAPTER.subprocess, 'run', side_effect=subprocess.TimeoutExpired('unit', 1)):
                with self.assertRaises(subprocess.TimeoutExpired): runner.call(['unit-only-command'])
            self.assertTrue((Path(tmp) / 'command-0002-intent.json').exists())
            self.assertFalse((Path(tmp) / 'command-0002-result.json').exists())

    def test_isolated_fault_exercises_distinct_units_and_exact_guard_cause_only(self):
        candidate = dict(zip(ADAPTER.CANDIDATE_FIELDS,
            ['1'*64,'2'*64,'3'*64,'4'*64,'5'*64,'LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE',
             'AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED',False,'DEFERRED_UNVERIFIED']))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); generation = 'q-111111111111'; fixture_id = 'b'*24
            root = base / 'qualification-schedule-fault' / fixture_id
            root.mkdir(parents=True)
            ADAPTER.write(root / 'inventory.json', {'selected':'independent source bytes'})
            old = ADAPTER.private(root / 'inventory.json')
            bound = {'schemaVersion':1,'purpose':'INTEGRITY_FAULT_ONLY','fixtureId':fixture_id,
                     'invocationId':'case-'+'a'*36,'generation':generation,'bundleSha256':'a'*64,
                     'candidateSha256':ADAPTER.candidate_sha256(candidate),'controllerSha256':'c'*64,
                     'inventorySha256':ADAPTER.digest(old),'selectedDailyBindingSha256':'d'*64,'userId':os.getuid()}
            expected = ADAPTER.write(root / 'binding.json',bound)
            invocation = {'invocationId':bound['invocationId'],'binding':{'generationId':generation,'candidate':candidate}}
            context = {'faultFixtureId':fixture_id,'faultFixtureBindingSha256':expected,
                       'bundleSha256':'a'*64,'controllerSha256':'c'*64,'dailyBindingSha256':'d'*64}
            cli = '/controller/p0-v3-platform'; token = fixture_id + '-' + expected
            name = 'p0v3-backup-fault-' + bound['controllerSha256']
            guard = name + '@' + token + '.service'
            alert = 'p0v3-backup-fault-alert-' + bound['controllerSha256'] + '@' + token + '.service'
            templates = {}
            for template, operation in ((name+'@.service','guard'),
                    ('p0v3-backup-fault-alert-'+bound['controllerSha256']+'@.service','alert')):
                body = ('[Unit]\n' + ('OnFailure=p0v3-backup-fault-alert-'+bound['controllerSha256']+
                    '@%i.service\n' if operation == 'guard' else '') + '[Service]\nRestart=no\n' +
                    'ExecStart='+cli+' release backup-schedule-fault-'+operation+'-instance %i\n')
                templates[template] = body
            result = {'schemaVersion':1,'status':'INVENTORY_SHA_MISMATCH',
                      'fixtureId':fixture_id,'bindingSha256':expected,'expectedSha256':ADAPTER.digest(old),
                      'observedSha256':ADAPTER.digest(old+b'\n'),'beforeSha256':ADAPTER.digest(old)}
            ADAPTER.write(root/'intent.json',result)
            ADAPTER.write(root/'result.json',result)
            with (root/'inventory.json').open('ab') as stream: stream.write(b'\n')
            start = {'schemaVersion':1,'fixtureId':fixture_id,'bindingSha256':expected,
                     'generation':generation,'bundleSha256':'a'*64,'invocationId':bound['invocationId'],
                     'controllerSha256':bound['controllerSha256'],'guardUnit':guard,'alertUnit':alert,
                     'guardTemplateSha256':ADAPTER.digest(templates[name+'@.service'].encode()),
                     'alertTemplateSha256':ADAPTER.digest(templates['p0v3-backup-fault-alert-'+bound['controllerSha256']+'@.service'].encode()),
                     'beforeSha256':ADAPTER.digest(old),'afterSha256':ADAPTER.digest(old+b'\n')}
            start_sha = ADAPTER.write(root/'start.intent.json',start)
            (root/'failure.alert').write_text(expected)
            os.chmod(root/'failure.alert',0o600)
            owner = {'schemaVersion':1,'status':'INVENTORY_SHA_MISMATCH','fixtureId':fixture_id,
                     'bindingSha256':expected,'generation':generation,'bundleSha256':'a'*64,
                     'invocationId':bound['invocationId'],'controllerSha256':bound['controllerSha256'],
                     'startIntentSha256':start_sha,'guardUnit':guard,'alertUnit':alert,
                     'guardTemplateSha256':start['guardTemplateSha256'],
                     'alertTemplateSha256':start['alertTemplateSha256'],
                     'guardInvocationId':'f'*32,'alertInvocationId':'e'*32,
                     'guardResultSha256':ADAPTER.digest(ADAPTER.private(root/'result.json')),
                     'alertSha256':ADAPTER.digest(ADAPTER.private(root/'failure.alert')),'slotCount':0}
            ADAPTER.write(root/'owner-result.json',owner)
            class Runner:
                def __init__(self): self.observed = []; self.artifacts = {}
                def record(self,key,value): self.artifacts[key] = value
                def call(self,args,expected=0):
                    self.observed.append(args)
                    if args[:2] == ['systemctl','cat']:
                        return '# /etc/systemd/system/'+args[-1]+'\n'+templates[args[-1]]
                    if args[:2] == ['systemctl','show']:
                        is_alert = args[2] == alert
                        return (('e' if is_alert else 'f')*32 if args[-2] == 'InvocationID' else
                            'success' if is_alert else 'exit-code')
                    raise AssertionError('no adapter mutation or start: '+repr(args))
            runner = Runner()
            ADAPTER.exercise_fault_fixture(context,invocation,runner,base,cli)
            self.assertEqual('INVENTORY_SHA_MISMATCH',runner.artifacts['integrity-fault-observed.json']['result']['status'])
            self.assertFalse((root/'slots').exists())
            self.assertEqual(old+b'\n',ADAPTER.private(root/'inventory.json'))
            self.assertFalse(any('start' in args or 'sudo' in args for args in runner.observed))
            wrong = copy.deepcopy(owner); wrong['guardResultSha256'] = '0'*64
            (root/'owner-result.json').write_text(json.dumps(wrong))
            with self.assertRaises(ValueError):
                ADAPTER.exercise_fault_fixture(context,invocation,Runner(),base,cli)
            other = copy.deepcopy(context); other['faultFixtureId'] = 'f'*24
            with self.assertRaises((ValueError,FileNotFoundError)):
                ADAPTER.exercise_fault_fixture(other,invocation,Runner(),base,cli)

    def test_wrong_scope_fails_before_any_command(self):
        request = {'schemaVersion': 1, 'invocation': {'serviceId': 'other', 'surface': 'native', 'binding': {}}, 'context': {}}
        runner = mock.Mock()
        with self.assertRaises(ValueError): ADAPTER.exercise(request, runner)
        runner.call.assert_not_called()

    def test_private_file_refuses_links_and_reused_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); path = root / 'record.json'
            ADAPTER.write(path, {'value': 'synthetic'})
            self.assertEqual({'value': 'synthetic'}, json.loads(ADAPTER.private(path)))
            with self.assertRaises(FileExistsError): ADAPTER.write(path, {})
            link = root / 'link'; link.symlink_to(path)
            with self.assertRaises(ValueError): ADAPTER.private(link)
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError): ADAPTER.private(path)


if __name__ == '__main__':
    unittest.main()

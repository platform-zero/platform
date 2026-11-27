#!/usr/bin/env python3
"""Exercise the actual runner entry with a recorder standing in for the fixed controller."""
import contextlib
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from disposable_test_run import CleanupBlocked, MaintenanceState, Workspace


RUNNER = Path(__file__).resolve().with_name('test-private-generation.py')
SPEC = importlib.util.spec_from_file_location('private_generation_runner', RUNNER)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class SeedOwner:
    def preflight(self, root):
        pass

    def reconcile(self, enrollment, cause):
        return MaintenanceState(enrollment.sha256, blocker='fixture-predecessor-not-yet-clean')


class DisposablePrivateGenerationRunnerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.receipts = Path(tmp.name)
        self.root = self.receipts / 'private-generation-test-workspace'
        self.controller = self.receipts / 'inert-controller'
        self.generation = 'q-111111111111'
        self.artifact = self.receipts / 'p0v3-generation-111111111111'
        self.calls = []

    def run_blocked(self, reason):
        def fixed_controller(args, **kwargs):
            self.calls.append(args)
            self.assertEqual([str(self.controller), 'release', 'legacy-disposable-maintenance'], args[:3])
            self.assertEqual(str(self.root), args[4])
            reply = {'schemaVersion': 1, 'status': 'BLOCKED', 'workspace': str(self.root), 'reason': reason,
                     'generation': None, 'enrollmentSha256': None, 'requestSha256': None}
            if args[3] == 'reconcile':
                reply.update(generation=args[5], enrollmentSha256=args[6])
                if args[7] != 'ABANDONED':
                    raw = (self.root / args[5] / 'retirement-request.json').read_bytes()
                    reply['requestSha256'] = hashlib.sha256(raw).hexdigest()
            else:
                self.assertEqual('check', args[3])
                self.assertEqual(5, len(args))
            return subprocess.CompletedProcess(args, 0, json.dumps(reply).encode(), b'')

        with patch.object(runner, 'RECEIPTS', self.receipts), patch.object(runner, 'CLI', self.controller), \
                patch.object(sys, 'argv', [str(RUNNER)]), patch('subprocess.run', side_effect=fixed_controller):
            with self.assertRaisesRegex(SystemExit, reason):
                runner.main()
        self.assertEqual([self.root], list(self.receipts.iterdir()), 'artifact escaped maintenance admission')

    def seed(self, outcome=None):
        with Workspace.held(self.root, SeedOwner()) as scope:
            enrolled = scope.enroll(self.generation, self.artifact, 'a' * 64)
            if outcome:
                with self.assertRaises(CleanupBlocked):
                    scope.request_retirement(enrolled, outcome, None)
        return enrolled

    def test_fresh_bootstrap_refusal_calls_only_real_runner_bridge_before_any_artifact_or_prepare(self):
        self.run_blocked('no-authorized-legacy-disposable-reclaimer')
        self.assertEqual(['check'], [argv[3] for argv in self.calls])
        self.assertEqual(['workspace.lock'], [path.name for path in self.root.iterdir()])

    def test_completed_predecessor_submits_exact_request_before_general_admission(self):
        enrolled = self.seed('FAIL')
        original = enrolled.retirement_request.read_bytes()
        self.run_blocked('no-authorized-legacy-disposable-reclaimer')
        self.assertEqual(['reconcile'], [argv[3] for argv in self.calls])
        self.assertEqual([self.generation, enrolled.sha256, 'FAIL'], self.calls[0][5:])
        self.assertEqual(original, enrolled.retirement_request.read_bytes())

    def test_actual_prepare_is_preceded_by_enrollment_and_fail_or_cancel_requests_retirement(self):
        for outcome in ('FAIL', 'CANCEL'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                receipts = Path(tmp)
                workspace = receipts / 'private-generation-test-workspace'
                generations, runtimes = receipts / 'generations', receipts / 'runtimes'
                generations.mkdir(mode=0o700)
                runtimes.mkdir(mode=0o700)
                fleet = receipts / 'p0v3-fleet-inert'
                fleet.mkdir(mode=0o700)
                (fleet / 'receipt.json').write_text(json.dumps({'deployments': [], 'retainedFenceHashes': {}}))
                inventory = receipts / 'inventory.json'
                inventory.write_text('{}')
                holder = self
                class Maintenance(SeedOwner):
                    def reconcile(self, enrollment, cause):
                        holder.assertEqual(outcome, cause)
                        holder.assertTrue(enrollment.retirement_request.is_file())
                        return MaintenanceState(enrollment.sha256, clearance_sha256='b' * 64)

                def command(argv, **kwargs):
                    if 'inspect-private-fleet.py' in Path(argv[1]).name:
                        output = {'passed': True, 'id': fleet.name}
                    elif argv[2] == 'generation-assembly-plan':
                        output = {'members': [{'recipe': 'sql-cache'}, {'recipe': 'foundation'}],
                                  'globalIntegrationValidated': False, 'fullStackQualification': False,
                                  'missingCapabilities': ['worklane', 'mastodon-rss-publisher', 'caddy']}
                    else:
                        self.assertEqual('generation-prepare', argv[2])
                        enrollment = workspace / self.generation
                        self.assertTrue((enrollment / 'disposition.json').is_file())
                        self.assertTrue((enrollment / 'artifact-ack.json').is_file())
                        records = json.loads((enrollment / 'prepare-intent.json').read_text())['resources']
                        self.assertEqual({'GENERATION_DIRECTORY', 'MEMBER_DIRECTORY', 'MEMBER_MANIFEST'},
                                         {row['kind'] for row in records})
                        if outcome == 'CANCEL':
                            raise KeyboardInterrupt()
                        return subprocess.CompletedProcess(argv, 1, b'', b'')
                    return subprocess.CompletedProcess(argv, 0, json.dumps(output).encode(), b'')

                inert_controller = runner.PLATFORM / 'fixture-inert-install' / 'bin' / 'platform'
                with patch.multiple(runner, RECEIPTS=receipts, GENERATIONS=generations, RUNTIMES=runtimes,
                                    CLI=inert_controller, LegacyMaintenanceClient=lambda _: Maintenance()), \
                        patch.object(runner.uuid, 'uuid4', return_value=SimpleNamespace(hex='111111111111')), \
                        patch.object(sys, 'argv', [str(RUNNER), '--inventory', str(inventory)]), \
                        patch('subprocess.run', side_effect=command), contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(SystemExit, 'Generation exercise failed'):
                        runner.main()
                receipt = json.loads((receipts / self.artifact.name / 'receipt.json').read_text())
                self.assertFalse(receipt['passed'])
                self.assertTrue(receipt['disposableCleanupComplete'])
                self.assertEqual([], list(generations.iterdir()))
                self.assertEqual([], list(runtimes.iterdir()))

    def test_default_and_application_workflows_keep_original_assertions_and_retirement_boundary(self):
        for apps in (False, True):
            with self.subTest(applications=apps), tempfile.TemporaryDirectory() as tmp:
                receipts = Path(tmp)
                generations, runtimes = (receipts / name for name in ('generations', 'runtimes'))
                for path in (generations, runtimes):
                    path.mkdir(mode=0o700)
                fleet = receipts / 'p0v3-fleet-inert'
                fleet.mkdir(mode=0o700)
                (fleet / 'receipt.json').write_text('{"deployments": [], "retainedFenceHashes": {}}')
                inventory = receipts / 'inventory.json'
                inventory.write_text('{}')
                graph = {'foundation': 3, 'sql-cache': 2}
                if apps:
                    graph.update(forgejo=2, planka=1)
                generation = self.generation
                cleanup = []
                journeys = []
                case = self

                class Maintenance(SeedOwner):
                    def reconcile(self, enrollment, cause):
                        artifact = receipts / ('p0v3-generation-' + enrollment.generation[2:])
                        case.assertTrue((artifact / 'home').is_dir())
                        case.assertTrue((artifact / 'tmp').is_dir())
                        case.assertEqual('PASS', cause)
                        request = json.loads(enrollment.retirement_request.read_bytes())
                        case.assertEqual(bundle_sha, request['bundleSha256'])
                        cleanup.append(cause)
                        return MaintenanceState(enrollment.sha256, clearance_sha256='b' * 64)

                bundle = b'{}'
                bundle_sha = hashlib.sha256(bundle).hexdigest()
                root = generations / generation
                names = [generation + '-' + recipe for recipe in graph]
                fences = {name: 'fixture-stop-fence' for name in names}
                audits = []

                def command(argv, **kwargs):
                    if 'inspect-private-fleet.py' in Path(argv[1]).name:
                        output = {'passed': True, 'id': fleet.name}
                    elif argv[0] == 'python3':
                        label = Path(argv[1]).stem.removeprefix('test-persistent-')
                        self.assertEqual(['--name', generation + '-' + label], argv[2:])
                        journeys.append(label)
                        output = {'passed': True, 'id': 'original-workflow-' + label}
                    elif 'container' in argv and 'inspect' in argv:
                        output = '\n'.join(hashlib.sha256(name.encode()).hexdigest() for name in argv[argv.index('{{.Id}}') + 1:])
                    elif argv[2] == 'generation-assembly-plan':
                        output = {'members': [{'recipe': recipe} for recipe in graph],
                                  'globalIntegrationValidated': False, 'fullStackQualification': False,
                                  'missingCapabilities': ['worklane', 'mastodon-rss-publisher', 'caddy']}
                    elif argv[2] == 'generation-prepare':
                        root.mkdir(mode=0o700)
                        (root / 'bundle.json').write_bytes(bundle)
                        for name in names:
                            member = runtimes / name
                            member.mkdir(mode=0o700)
                            (member / 'runtime.jobs').write_bytes(b'original-jobs')
                            recipe = name[len(generation) + 1:]
                            (runtimes / (name + '.json')).write_text(json.dumps({'processes': [
                                {'id': f'p{i}'} for i in range(graph[recipe])]}))
                        output = generation + ' ' + bundle_sha
                    elif argv[2] == 'generation-test-stage':
                        self.assertTrue((receipts / 'private-generation-test-workspace' / generation / 'prepare-ack.json').is_file())
                        output = {'passed': True}
                    elif argv[2] == 'generation-audit':
                        audits.append(argv[2])
                        state = {1: 'absent', 2: 'running', 3: 'exited'}[len(audits)]
                        output = {'members': [{'name': name, 'existingResources': 0,
                                   'maintenanceId': fences[name] if state == 'exited' else None,
                                   'statuses': [{'state': state}] * count}
                                  for name, count in zip(names, graph.values())]}
                    else:
                        self.assertEqual('generation-isolate', argv[2])
                        output = {'passed': True, 'bundleSha256': bundle_sha, 'fences': fences}
                        (root / 'isolate.result.json').write_text(json.dumps(output))
                    return subprocess.CompletedProcess(argv, 0, (json.dumps(output) if isinstance(output, dict) else output).encode(), b'')

                with patch.multiple(runner, RECEIPTS=receipts, GENERATIONS=generations, RUNTIMES=runtimes,
                                    CLI=runner.PLATFORM / 'fixture-inert-install' / 'bin' / 'platform',
                                    LegacyMaintenanceClient=lambda _: Maintenance()), \
                        patch.object(runner.uuid, 'uuid4', return_value=SimpleNamespace(hex='111111111111')), \
                        patch.object(sys, 'argv', [str(RUNNER), '--inventory', str(inventory)] + (['--applications'] if apps else [])), \
                        patch('subprocess.run', side_effect=command), contextlib.redirect_stdout(io.StringIO()) as stdout:
                    try:
                        runner.main()
                    except SystemExit as exc:
                        self.fail(f'{exc}: {stdout.getvalue()}')
                receipt = json.loads((receipts / self.artifact.name / 'receipt.json').read_bytes())
                self.assertEqual(list(graph), journeys)
                self.assertEqual(['PASS'], cleanup)
                self.assertTrue(receipt['passed'] and receipt['nativeWorkflowsPassed'] and receipt['disposableCleanupComplete'])
                self.assertTrue(receipt['containerIdentitiesPreserved'] and receipt['initializerLedgersUnchanged'])
                self.assertTrue(receipt['protectedFleetUnchanged'] and receipt['retainedOriginalFencesUnchanged'])
                self.assertEqual(7 if apps else 5, receipt['logicalProducts'])
                for directory in ('home', 'tmp'):
                    self.assertFalse((receipts / self.artifact.name / directory).exists())

    def test_simulated_isolation_refuses_before_enrollment_or_controller_call(self):
        with patch.object(runner, 'RECEIPTS', self.receipts), patch.object(sys, 'argv', [str(RUNNER), '--simulate-interrupted-isolation']), \
                patch('subprocess.run') as child, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                runner.main()
        child.assert_not_called()
        self.assertFalse(self.root.exists())

    def test_abandoned_predecessor_is_reported_without_fabricating_completion_or_allocating(self):
        enrolled = self.seed()
        self.run_blocked('abandoned-owner-and-children-not-established')
        self.assertEqual(['reconcile'], [argv[3] for argv in self.calls])
        self.assertEqual([self.generation, enrolled.sha256, 'ABANDONED'], self.calls[0][5:])
        self.assertFalse(enrolled.retirement_request.exists())


class CanonicalPrivateGenerationRunnerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.receipts = Path(tmp.name)
        self.root = self.receipts / 'private-generation-canonical-test-workspace'
        self.controller = Path('/fixture-inert-controller/bin/p0-v3-platform')
        self.calls, self.created, self.removed = [], [], []
        self.live, self.cleaned, self.observed = {}, {}, set()
        self.foreign = {'borrowed-image': 'sha256:' + 'e' * 64, 'unrelated-network': 'f' * 64}

    def command(self, args, **kwargs):
        self.assertEqual([str(self.controller), 'release', 'canonical-disposable-test'], args[:3])
        phase, generation = args[3:5]
        self.calls.append((phase, generation))
        enrolled = None if phase == 'check' else args[5]
        reply = {'status': 'READY', 'generation': None if phase == 'check' else generation,
                 'enrollmentSha256': enrolled, 'clearanceSha256': None, 'blocker': None,
                 'networkId': None, 'containerId': None, 'reused': False, 'outcome': None}
        run = self.root / generation
        if phase != 'check':
            disposition = (run / 'disposition.json').read_bytes()
            self.assertEqual(enrolled, hashlib.sha256(disposition).hexdigest())
            self.assertEqual('CANONICAL_V2', json.loads(disposition)['store'])
        if phase == 'open':
            self.assertNotIn(generation, self.live)
            self.assertFalse((run / 'retirement-request.json').exists())
            raw_definition = (run / 'smoke-definition.json').read_bytes()
            self.assertEqual(json.loads(disposition)['definitionSha256'], hashlib.sha256(raw_definition).hexdigest())
            definition = json.loads(raw_definition)
            self.assertEqual('canonical-network-lifecycle-smoke/v1', definition['scope'])
            self.assertEqual(args[6] if len(args) == 7 else None, definition['borrowedImageId'])
            ids = (f'{len(self.created) + 1:064x}', 'c' * 64 if len(args) == 7 else None)
            if len(args) == 7:
                self.assertEqual(self.foreign['borrowed-image'], args[6])
            self.created.append(ids)
            self.live[generation] = ids
            reply.update(status='OPEN', networkId=ids[0], containerId=ids[1])
        elif phase == 'reuse':
            self.assertEqual(6, len(args))
            ids = self.live[generation]
            self.observed.add(generation)
            reply.update(status='OPEN', networkId=ids[0], containerId=ids[1], reused=True)
        elif phase == 'reconcile':
            self.assertEqual(6, len(args))
            if generation not in self.cleaned:
                request = run / 'retirement-request.json'
                outcome = json.loads(request.read_text())['outcome'] if request.exists() else 'ABANDONED'
                self.assertTrue(generation in self.observed or outcome != 'PASS')
                ids = self.live.pop(generation, (None, None))
                self.removed.extend(x for x in reversed(ids) if x)
                self.cleaned[generation] = (outcome, ids)
            outcome, ids = self.cleaned[generation]
            reply.update(status='CLEARED', clearanceSha256=hashlib.sha256(generation.encode()).hexdigest(),
                         networkId=ids[0], containerId=ids[1], reused=generation in self.observed, outcome=outcome)
        else:
            self.assertEqual('check', phase)
            self.assertEqual(5, len(args))
        return subprocess.CompletedProcess(args, 0, json.dumps(reply).encode(), b'')

    def smoke(self, nonce, *args, expect=None):
        output = io.StringIO()
        with patch.multiple(runner, RECEIPTS=self.receipts, CLI=self.controller), \
                patch.object(sys, 'argv', [str(RUNNER), '--lifecycle-smoke', *args]), \
                patch.object(runner.uuid, 'uuid4', return_value=SimpleNamespace(hex=nonce)), \
                patch('subprocess.run', side_effect=self.command), contextlib.redirect_stdout(output):
            if expect:
                with self.assertRaisesRegex(SystemExit, expect):
                    runner.main()
            else:
                runner.main()
        return json.loads(output.getvalue()) if output.getvalue() else None

    def test_two_explicit_smoke_cycles_join_separate_reuse_and_retirement_without_workflow_claim(self):
        baseline = dict(self.foreign)
        passed = self.smoke('111111111111', '--borrowed-image', self.foreign['borrowed-image'])
        failed = self.smoke('222222222222', '--smoke-fail', expect='failed as injected; exact cleanup verified')
        self.assertTrue(passed['passed'] and passed['sameIdReused'])
        self.assertFalse(failed['passed'] or failed['sameIdReused'] or passed['fullStackQualification'])
        self.assertEqual({}, self.live)
        self.assertEqual(baseline, self.foreign)
        self.assertEqual(['check', 'open', 'reuse', 'reconcile', 'reconcile', 'check', 'open', 'reconcile'],
                         [phase for phase, _ in self.calls])
        self.assertEqual([self.created[0][1], self.created[0][0], self.created[1][0]], self.removed)
        self.assertTrue(all(not path.name.startswith('p0v3-generation-') for path in self.receipts.iterdir()))

    def test_abandoned_canonical_owner_is_reconciled_before_next_open_and_never_gets_a_completion_request(self):
        generation = 'q-111111111111'
        child = os.fork()
        if child == 0:
            try:
                with Workspace.held(self.root, SeedOwner(), store='CANONICAL_V2') as scope:
                    scope.enroll(generation, self.receipts / 'p0v3-generation-111111111111', 'a' * 64)
                    os._exit(19)
            except BaseException:
                os._exit(20)
        _, status = os.waitpid(child, 0)
        self.assertEqual(19, os.waitstatus_to_exitcode(status))
        self.live[generation] = ('d' * 64, None)
        self.smoke('222222222222')
        self.assertEqual(('reconcile', generation), self.calls[0])
        self.assertEqual('ABANDONED', self.cleaned[generation][0])
        self.assertFalse((self.root / generation / 'retirement-request.json').exists())
        self.assertEqual({}, self.live)

    def test_post_open_boundary_is_visible_with_no_reuse_or_retirement_yet(self):
        run = self.root / 'q-111111111111'
        def timeout(*args):
            self.assertEqual(60, args[-1])
            self.assertTrue((run / 'open-report.json').is_file())
            self.assertFalse((run / 'reuse-report.json').exists())
            self.assertFalse((run / 'retirement-request.json').exists())
            return [], [], []
        with patch.object(runner.select, 'select', side_effect=timeout):
            boundary = self.smoke('111111111111', '--hold-after-open', expect='canonical-open-handoff-not-continued')
        self.assertEqual('canonical-smoke-open-acknowledged', boundary['event'])
        self.assertEqual(str(run / 'open-report.json'), boundary['report'])
        self.assertEqual(['check', 'open', 'reconcile'], [phase for phase, _ in self.calls])
        self.assertEqual('FAIL', self.cleaned['q-111111111111'][0])
        self.assertEqual({}, self.live)

    def test_smoke_cannot_stand_in_for_normal_workflows(self):
        self.smoke('111111111111', '--applications', expect='2')
        self.assertEqual([], self.calls)
        self.assertFalse(self.root.exists())

    def test_restore_drivers_refuse_before_artifacts_or_source_lookup_without_explicit_retention(self):
        for script in ('test-generation-restore.py', 'test-import-interruption.py'):
            file = RUNNER.with_name(script)
            spec = importlib.util.spec_from_file_location('retained_restore_test_driver', file)
            driver = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(driver)
            arguments = [str(file), '--generation', 'q-987654abcdef', '--bundle', 'd' * 64,
                         '--capture', 'cap-abcdef987654', '--kopia', '--isolated-store']
            with self.subTest(script=script), patch.object(driver, 'BASE', self.receipts), \
                    patch.object(sys, 'argv', arguments), contextlib.redirect_stderr(io.StringIO()) as stderr, \
                    patch('subprocess.run', side_effect=AssertionError('unexpected command')):
                with self.assertRaisesRegex(SystemExit, '2'):
                    driver.main()
                self.assertIn('--retain-deployment', stderr.getvalue())
                self.assertEqual([], list(self.receipts.iterdir()))


if __name__ == '__main__':
    unittest.main()

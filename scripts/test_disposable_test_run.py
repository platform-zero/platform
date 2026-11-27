#!/usr/bin/env python3
"""Source-only disposable workspace contract. No Podman, systemd or host test."""
import fcntl
import json
import os
from pathlib import Path
import tempfile
import unittest

from disposable_test_run import CleanupBlocked, MaintenanceState, Workspace


A = 'a' * 64
B = 'b' * 64
FIRST = 'q-111111111111'
SECOND = 'q-222222222222'


class FixtureMaintenance:
    """Inert independent owner; the workspace itself has no removal callback."""
    def __init__(self):
        self.foreign = {'ordinary-retained-control'}
        self.owned = {}
        self.events = []
        self.closed = {}
        self.alive = set()
        self.blocker = None
        self.authorized = True

    def preflight(self, workspace):
        if not self.authorized:
            raise CleanupBlocked('test-maintenance-authority-unavailable')

    def reconcile(self, enrollment, cause):
        target = enrollment.generation
        self.events.append((target, 'request', cause))
        if (cause == 'ABANDONED' and target in self.alive) or self.blocker:
            return MaintenanceState(enrollment.sha256, blocker=self.blocker or 'original-owner-still-live')
        if target not in self.closed:
            self.events.append((target, 'fence', None))
            self.events.extend((target, 'remove', native_id) for native_id in self.owned.pop(target, ()))
            self.closed[target] = enrollment.sha256
        if self.closed[target] != enrollment.sha256:
            return MaintenanceState(enrollment.sha256, blocker='foreign-enrollment')
        return MaintenanceState(enrollment.sha256, clearance_sha256=B)


class DisposableTestRunTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name) / 'private-generation-workspace'
        self.maintenance = FixtureMaintenance()

    def enroll(self, workspace, generation):
        e = workspace.enroll(generation, self.root.parent / ('p0v3-generation-' + generation[2:]), A)
        declared = json.loads(e.disposition.read_text())
        self.assertEqual((generation, 'DISPOSABLE', 'LEGACY', A), (
            declared['generation'], declared['disposition'], declared['store'], declared['definitionSha256']))
        # Fixture create is intentionally impossible before disposition is present.
        self.maintenance.owned[generation] = {f'{generation}-native-1', f'{generation}-native-2'}
        return e

    def test_two_cycles_pass_then_fail_return_to_baseline_and_preserve_retained_control(self):
        before = set(self.maintenance.foreign)
        enrollments = []
        for generation, outcome in ((FIRST, 'PASS'), (SECOND, 'FAIL')):
            with Workspace.held(self.root, self.maintenance) as workspace:
                enrollment = self.enroll(workspace, generation)
                original = enrollment.disposition.read_bytes()
                self.assertEqual(B, workspace.request_retirement(enrollment, outcome, A))
                self.assertEqual({}, self.maintenance.owned)
                self.assertEqual(before, self.maintenance.foreign)
                self.assertEqual(original, enrollment.disposition.read_bytes())
                self.assertEqual(outcome, json.loads(enrollment.retirement_request.read_text())['outcome'])
                enrollments.append(enrollment)
        self.assertEqual(4, sum(event == 'remove' for _, event, _ in self.maintenance.events))
        self.assertTrue(all(e.disposition.exists() and e.retirement_request.exists() for e in enrollments))

    def test_no_effects_can_start_after_successful_or_blocked_retirement(self):
        for target, blocker in ((FIRST, None), (SECOND, 'dependency-still-live')):
            with self.subTest(blocker=blocker), Workspace.held(self.root, self.maintenance) as scope:
                enrollment = self.enroll(scope, target)
                self.maintenance.blocker = blocker
                if blocker:
                    with self.assertRaisesRegex(CleanupBlocked, blocker):
                        scope.request_retirement(enrollment, 'FAIL', A)
                else:
                    scope.request_retirement(enrollment, 'PASS', A)
                original = enrollment.retirement_request.read_bytes()
                artifact = self.root.parent / ('p0v3-generation-' + target[2:])
                for action in (lambda: scope.allocate_artifact(enrollment, artifact),
                               lambda: scope.prepare_intent(enrollment, self.root.parent / target, []),
                               lambda: scope.acknowledge_prepare(enrollment, A),
                               lambda: scope.request_retirement(enrollment, 'PASS', A)):
                    with self.assertRaisesRegex(CleanupBlocked, 'retirement-already-started'):
                        action()
                self.assertFalse(artifact.exists())
                self.assertFalse((enrollment.directory / 'prepare-intent.json').exists())
                self.assertEqual(original, enrollment.retirement_request.read_bytes())

    def test_scratch_cleanup_keeps_receipts_and_does_not_follow_links(self):
        control = self.root.parent / 'retained-control'
        control.mkdir()
        (control / 'marker').write_text('keep')
        with Workspace.held(self.root, self.maintenance) as scope:
            e = self.enroll(scope, FIRST)
            artifact = self.root.parent / ('p0v3-generation-' + FIRST[2:])
            scope.allocate_artifact(e, artifact)
            (artifact / 'receipt').write_text('evidence')
            cache = artifact / 'home' / '.cache'
            cache.mkdir(); (cache / 'state').write_text('scratch')
            (artifact / 'tmp' / 'outside').symlink_to(control, target_is_directory=True)
            digest = scope.request_retirement(e, 'PASS', A)
            self.assertNotEqual(B, digest)  # Joined native + local clearance.
        self.assertEqual('keep', (control / 'marker').read_text())
        self.assertEqual(['receipt'], os.listdir(artifact))
        self.assertEqual('ABSENT', json.loads((e.directory / 'scratch-clean.json').read_text())['state'])
        # A later run must not adopt and delete a replacement under the old name.
        (artifact / 'tmp').mkdir(); (artifact / 'tmp' / 'foreign').touch()
        with self.assertRaises(CleanupBlocked):
            with Workspace.held(self.root, self.maintenance):
                self.fail('Replaced closed scratch path silently adopted')
        self.assertTrue((artifact / 'tmp' / 'foreign').exists())

    def test_scratch_cleanup_refuses_foreign_hard_link_before_removing_anything(self):
        with Workspace.held(self.root, self.maintenance) as scope:
            e = self.enroll(scope, FIRST)
            artifact = self.root.parent / ('p0v3-generation-' + FIRST[2:])
            scope.allocate_artifact(e, artifact)
            control = artifact / 'keep'; control.write_text('not scratch')
            (artifact / 'home' / 'temp').touch()
            os.link(control, artifact / 'tmp' / 'hard-link')
            with self.assertRaisesRegex(CleanupBlocked, 'unsupported-or-foreign'):
                scope.request_retirement(e, 'FAIL', A)
            self.assertTrue((artifact / 'home' / 'temp').exists())
            self.assertFalse((e.directory / 'scratch-clean.json').exists())
            self.assertEqual('not scratch', control.read_text())

    def test_reconcile_partial_scratch_cleanup_without_repeating_native_removals(self):
        from unittest.mock import patch
        with Workspace.held(self.root, self.maintenance) as scope:
            e = self.enroll(scope, FIRST)
            artifact = self.root.parent / ('p0v3-generation-' + FIRST[2:])
            scope.allocate_artifact(e, artifact)
            original = os.rmdir
            def interrupted(path, *, dir_fd=None):
                if path == 'tmp':
                    raise InterruptedError('simulated loss after first directory')
                return original(path, dir_fd=dir_fd)
            with patch('disposable_test_run.os.rmdir', interrupted), self.assertRaisesRegex(CleanupBlocked, 'scratch-clearance-incomplete'):
                scope.request_retirement(e, 'FAIL', A)
        self.assertFalse((artifact / 'home').exists())
        self.assertTrue((artifact / 'tmp').exists())
        with Workspace.held(self.root, self.maintenance):
            self.assertFalse((artifact / 'tmp').exists())
        self.assertEqual(2, sum(event == 'remove' for _, event, _ in self.maintenance.events))
        self.assertTrue((e.directory / 'scratch-clean.json').exists())

    def test_cancel_is_a_retirement_request_and_not_a_pass(self):
        with Workspace.held(self.root, self.maintenance) as workspace:
            enrollment = self.enroll(workspace, FIRST)
            workspace.request_retirement(enrollment, 'CANCEL', None)
            self.assertEqual('CANCEL', json.loads(enrollment.retirement_request.read_text())['outcome'])
        self.assertEqual({}, self.maintenance.owned)

    def test_abandoned_run_is_not_deleted_while_owner_is_possible_and_fenced_before_removal(self):
        with Workspace.held(self.root, self.maintenance) as workspace:
            predecessor = self.enroll(workspace, FIRST)
        self.maintenance.alive.add(FIRST)
        with self.assertRaisesRegex(CleanupBlocked, 'original-owner-still-live'):
            with Workspace.held(self.root, self.maintenance):
                self.fail('New allocation admitted before abandoned cleanup')
        self.assertFalse((self.root / SECOND).exists())
        self.assertFalse(predecessor.retirement_request.exists())
        self.assertEqual([], [event for event in self.maintenance.events if event[1] == 'remove'])
        self.maintenance.alive.clear()
        with Workspace.held(self.root, self.maintenance) as workspace:
            self.assertEqual({}, self.maintenance.owned)
            successor = self.enroll(workspace, SECOND)
            workspace.request_retirement(successor, 'PASS', A)
        transitions = [event for g, event, _ in self.maintenance.events if g == FIRST and event != 'request']
        self.assertEqual(['fence', 'remove', 'remove'], transitions)
        self.assertFalse(predecessor.retirement_request.exists())  # No fabricated original completion.
        self.assertEqual({}, self.maintenance.owned)

    def test_process_exit_without_finally_leaves_disposition_for_next_owner(self):
        reader, writer = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(reader)
            try:
                with Workspace.held(self.root, self.maintenance) as workspace:
                    self.enroll(workspace, FIRST)
                    os.write(writer, b'y')
                    os._exit(17)  # No user-level completion or retirement code ran.
            except BaseException:
                os._exit(18)
        os.close(writer)
        try:
            self.assertEqual(b'y', os.read(reader, 1))
        finally:
            os.close(reader)
            _, status = os.waitpid(child, 0)
        self.assertEqual(17, os.waitstatus_to_exitcode(status))
        disposition = self.root / FIRST / 'disposition.json'
        raw = disposition.read_bytes()
        self.assertEqual(child, json.loads(raw)['owner']['pid'])
        self.assertFalse((disposition.parent / 'retirement-request.json').exists())
        self.maintenance.owned[FIRST] = {'scratch-original-native-id'}
        with Workspace.held(self.root, self.maintenance):
            self.assertEqual({}, self.maintenance.owned)
        self.assertEqual(raw, disposition.read_bytes())
        self.assertEqual([(FIRST, 'request', 'ABANDONED'), (FIRST, 'fence', None),
                          (FIRST, 'remove', 'scratch-original-native-id')], self.maintenance.events)

    def test_blocked_cleanup_is_durable_and_retry_gates_next_enrollment(self):
        with Workspace.held(self.root, self.maintenance) as workspace:
            enrollment = self.enroll(workspace, FIRST)
            self.maintenance.blocker = 'rollback-reference-unclosed'
            with self.assertRaisesRegex(CleanupBlocked, 'rollback-reference-unclosed'):
                workspace.request_retirement(enrollment, 'FAIL', A)
        raw = enrollment.retirement_request.read_bytes()
        with self.assertRaisesRegex(CleanupBlocked, 'rollback-reference-unclosed'):
            with Workspace.held(self.root, self.maintenance):
                self.fail('Unresolved predecessor admitted another deployment')
        self.assertEqual(raw, enrollment.retirement_request.read_bytes())
        self.assertEqual({FIRST}, set(self.maintenance.owned))
        self.assertFalse((self.root / SECOND).exists())

    def test_nested_runner_cannot_enter_or_drop_the_controllers_posix_lock(self):
        with Workspace.held(self.root, self.maintenance):
            with self.assertRaisesRegex(CleanupBlocked, 'already-owned'):
                with Workspace.held(self.root, self.maintenance):
                    self.fail('Nested admission can retire an active run')
            # JVM owner proofs use the POSIX record lock, not the Python guard.
            child = os.fork()
            if child == 0:
                try:
                    with (self.root / 'workspace.lock').open('r+b') as probe:
                        fcntl.lockf(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    os._exit(0)
                except BaseException:
                    os._exit(2)
                os._exit(1)
            self.assertEqual(0, os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
        with Workspace.held(self.root, self.maintenance):
            pass  # Both locks released on normal exit.

    def test_fork_does_not_delegate_parent_workspace_to_child(self):
        with Workspace.held(self.root, self.maintenance) as owner:
            child = os.fork()
            if child == 0:
                try:
                    owner.enroll(FIRST, self.root.parent / ('p0v3-generation-' + FIRST[2:]), A)
                except CleanupBlocked:
                    os._exit(0)
                except BaseException:
                    os._exit(2)
                os._exit(1)
            self.assertEqual(0, os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
            self.assertFalse((self.root / FIRST).exists())
            enrollment = self.enroll(owner, FIRST)
            self.assertEqual(B, owner.request_retirement(enrollment, 'PASS', A))

    def test_canonical_enrollment_and_recovery_bind_store_without_changing_legacy_records(self):
        root = self.root.parent / 'private-generation-canonical-test-workspace'
        with Workspace.held(root, self.maintenance, store='CANONICAL_V2') as owner:
            e = owner.enroll(FIRST, root.parent / ('p0v3-generation-' + FIRST[2:]), A)
        record = json.loads(e.disposition.read_bytes())
        self.assertEqual('CANONICAL_V2', record['store'])
        self.assertEqual(str(root), record['workspace'])
        with Workspace.held(root, self.maintenance, store='CANONICAL_V2'):
            self.assertEqual([(FIRST, 'request', 'ABANDONED'), (FIRST, 'fence', None)], self.maintenance.events)
        with self.assertRaisesRegex(CleanupBlocked, 'mismatched-test-workspace-store'):
            with Workspace.held(root, self.maintenance):
                self.fail('Sent canonical receipt to legacy maintenance')
        for invalid in ('CANONICAL_V2', 'other'):
            with self.assertRaisesRegex(CleanupBlocked, 'mismatched-test-workspace-store'):
                with Workspace.held(self.root, self.maintenance, store=invalid):
                    self.fail('Accepted incompatible test workspace')
        self.assertFalse(self.root.exists())
        # A changed store field also refuses before submitting anything to maintenance.
        record['store'] = 'LEGACY'
        e.disposition.write_text(json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n')
        with self.assertRaisesRegex(CleanupBlocked, 'foreign-test-disposition'):
            with Workspace.held(root, self.maintenance, store='CANONICAL_V2'):
                self.fail('Reconciled a receipt for the wrong engine')
        self.assertEqual(2, len(self.maintenance.events))

    def test_no_maintenance_authority_means_no_enrollment(self):
        self.maintenance.authorized = False
        with self.assertRaisesRegex(CleanupBlocked, 'test-maintenance-authority-unavailable'):
            with Workspace.held(self.root, self.maintenance):
                self.fail('Unavailable authority admitted a new test')
        self.assertEqual(['workspace.lock'], [path.name for path in self.root.iterdir()])


if __name__ == '__main__':
    unittest.main()

"""Offline checks of the host action boundaries, without running a client."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
from subprocess import CalledProcessError, DEVNULL, TimeoutExpired
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from actions import action, timed_out_step
from failure_steps import step_exit
from pair import CaseFailure, FixtureConflict


class ActionPhases(unittest.TestCase):
    def attempt(self, before=None, child=None, after=None, case=('sogo','web')):
        @contextmanager
        def handoff(index, suite):
            self.assertEqual(suite, case[0]+'-sso')
            if before:
                raise before
            try:
                yield {}
            finally:
                if after:
                    raise after
        events=[]
        timeline=SimpleNamespace(event=lambda kind,**fields:events.append((kind,fields)))
        site = SimpleNamespace(handoff=handoff, disjoint=True, files=True, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False,timeline=timeline)
        with patch('actions.subprocess.run', side_effect=child) as run:
            try:
                action(site, case, '/unused', '/unused')
            finally:
                self.assertEqual(run.call_count, int(not before))
                if run.called:
                    self.assertEqual([kind for kind,_ in events],['client-started','client-ended'])
                    for _,fields in events:
                        self.assertEqual(set(fields),{'case','journey','client'})
                        self.assertEqual((fields['journey'],fields['client']),case)
                        self.assertIsInstance(fields['case'],int)
                    for stream in ('stdin','stdout','stderr'):
                        self.assertEqual(run.call_args.kwargs[stream], DEVNULL)

    def test_measured_boundary_not_free_form_exception(self):
        for phase, faults in [
                ('fixture-handoff', {'before': ValueError('private')}),
                ('client-start', {'child': FileNotFoundError('private')}),
                ('client-exit', {'child': CalledProcessError(1, ['private'])}),
                ('client-timeout', {'child': TimeoutExpired(['private'], 1)}),
                ('handoff-close', {'after': ValueError('private')}),
                ('handoff-close', {'child': CalledProcessError(1,['private']), 'after': OSError('private')})]:
            with self.subTest(phase=phase), self.assertRaises(CaseFailure) as caught:
                self.attempt(**faults)
            self.assertEqual(caught.exception.args, (phase,))

    def test_timeout_only_accepts_a_single_case_specific_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'client-phase'; env={'PW_SITE':directory}
            case=('jellyfin','web')
            path.write_bytes(b'version stage\n')
            self.assertIsNone(timed_out_step(env,case))
            path.write_bytes(b'resume-playback\n')
            self.assertEqual(timed_out_step(env,case),'resume-playback')
            self.assertIsNone(timed_out_step(env,('homeassistant','web')))
            path.write_bytes(b'resume-playback\nprivate-app-text\n')
            self.assertIsNone(timed_out_step(env,case))
            path.rename(path.with_name('other'))
            path.symlink_to('other')
            self.assertIsNone(timed_out_step(env,case))

    def test_donetick_reports_a_fixed_stage_without_forwarding_process_output(self):
        case=('donetick','web')
        step='warm-exchange'
        with self.assertRaises(CaseFailure) as caught:
            self.attempt(child=CalledProcessError(step_exit(case,step),['private'],stderr=b'private'),case=case)
        self.assertEqual(caught.exception.args,('client-exit',step))
        with tempfile.TemporaryDirectory() as directory:
            phase=Path(directory)/'client-phase'
            phase.write_bytes(b'warm-exchange\n')
            self.assertEqual(timed_out_step({'PW_SITE':directory},case),step)
            phase.write_bytes(b'warm-exchange\nprivate\n')
            self.assertIsNone(timed_out_step({'PW_SITE':directory},case))

    def test_planka_preserves_legacy_stage_and_tags_independent_signouts(self):
        case=('planka','web')
        self.assertEqual(step_exit(case,'session-control'),56)
        for step in ('control-app-logout','control-issuer-logout','control-fresh-prompt',
                     'control-native-end','control-native-revoked','control-clear-session'):
            code=step_exit(case,step)
            self.assertGreaterEqual(code,64)
            with self.assertRaises(CaseFailure) as caught:
                self.attempt(child=CalledProcessError(code,['private']),case=case)
            self.assertEqual(caught.exception.args,('client-exit',step))

    def test_admission_and_success_remain_distinct(self):
        with self.assertRaises(FixtureConflict) as caught:
            self.attempt(before=FixtureConflict('site-owner'))
        self.assertEqual(caught.exception.args, ('site-owner',))
        self.attempt()

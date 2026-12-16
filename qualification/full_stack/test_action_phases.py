"""Offline checks of the host action boundaries, without running a client."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
from subprocess import CalledProcessError, DEVNULL, TimeoutExpired
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from actions import action, timed_out_step
from bound_client import livekit_web
from failure_steps import client_step, step_exit
from pair import CaseFailure, FixtureConflict


class ActionPhases(unittest.TestCase):
    def attempt(self, before=None, child=None, after=None, case=('sogo','web')):
        @contextmanager
        def handoff(index, suite):
            self.assertEqual(suite, {'firefly-iii':'firefly-sso','livekit':'element'}.get(case[0],case[0]+'-sso'))
            if before:
                raise before
            try:
                yield {}
            finally:
                if after:
                    raise after
        events=[]
        timeline=SimpleNamespace(event=lambda kind,**fields:events.append((kind,fields)))
        site = SimpleNamespace(handoff=handoff, disjoint=True, files=True, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False, rtc=True,timeline=timeline)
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

    def test_office_checkpoint_does_not_imply_saved_document_or_revocation(self):
        case=('onlyoffice','web')
        stages=('checkpoint','close-editors','open-library','saved-download','saved-document',
                'verify-coedits','close-collaborator','reopen-share','revoke',
                'returning-collaborator','verify-revocation','browser-close')
        codes=[step_exit(case,stage) for stage in stages]
        self.assertEqual(len(set(codes)),len(stages))
        for code,stage in zip(codes,stages):
            self.assertIn(code,range(40,72))
            with self.assertRaises(CaseFailure) as caught:
                self.attempt(child=CalledProcessError(code,['private'],stderr=b'private'),case=case)
            self.assertEqual(caught.exception.args,('client-exit',stage))

    def test_firefly_ledger_never_attributes_its_failures_to_the_importer(self):
        case=('firefly-iii','web')
        for label in ('expense-source','submit-expense','expense-redirect','fresh-owner-login','warm-ledger'):
            code=step_exit(case,label)
            self.assertIsNone(client_step(('firefly-iii','web-importer'),code))
            with self.assertRaises(CaseFailure) as caught:
                self.attempt(child=CalledProcessError(code,['private'],stderr=b'private'),case=case)
            self.assertEqual(caught.exception.args,('client-exit',label))

    def test_call_web_reports_only_its_own_last_marker_and_never_relaunches(self):
        case=('livekit','web')
        with tempfile.TemporaryDirectory() as directory:
            marker=Path(directory)/'client-phase';env={'PW_SITE':directory}
            for raw,step in [('caller-signin\n','caller-signin'),('callee-admission\n','callee-admission'),
                             ('caller-menu\n','caller-menu'),('caller-choice\n','caller-choice'),
                             ('caller-widget\n','caller-widget'),('callee-open\n','callee-open'),
                             ('callee-widget\n','callee-widget'),('peer-lobby\n',None),
                             ('remote-mute\n','remote-mute'),('phone-signin\n',None),('private\n',None),
                             ('room-invite\nprivate\n',None),('room-denial',None)]:
                for fault in (TimeoutExpired(['private'],1),CalledProcessError(41,['private'],stderr=b'private')):
                    with self.subTest(raw=raw,fault=type(fault).__name__):
                        marker.write_text(raw);stages=[]
                        with patch('bound_client.sp.run',side_effect=fault) as run,self.assertRaises(type(fault)):
                            livekit_web(env,stages.append)
                        run.assert_called_once();self.assertEqual(stages,['launch',step])
                        code=step_exit(case,stages[-1]);self.assertEqual(client_step(case,code),step)
                        with self.assertRaises(CaseFailure) as caught:
                            self.attempt(child=CalledProcessError(code,['private']),case=case)
                        self.assertEqual(caught.exception.args,('client-exit',step) if step else ('client-exit',))

    def test_call_phone_distinguishes_invitation_from_browser_lobby_and_admission(self):
        case=('livekit','stock-android')
        for step in ('phone-invitation','phone-accept','peer-lobby','peer-admission'):
            self.assertEqual(client_step(case,step_exit(case,step)),step)
            self.assertEqual(step_exit(('livekit','web'),step),1)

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

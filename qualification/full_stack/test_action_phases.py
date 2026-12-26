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
        site = SimpleNamespace(handoff=handoff, actors=dict(disjoint=True,files=True), terminal=False, rtc=True,timeline=timeline)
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
        forge=('forgejo','web')
        for phase,step in [('client-exit','owner-login'),('client-timeout','suspended-admission'),
                           ('handoff-close','missing-guest-witness')]:
            self.assertEqual(CaseFailure(phase,step).diagnostic(forge),dict(phase=phase,step=step))
        for args in [('client-exit','untrusted'),('fixture-handoff','owner-login'),('client-exit',None),
                     ('client-timeout','owner-login','extra'),('unknown',),()]:
            self.assertEqual(CaseFailure(*args).diagnostic(forge),{})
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
                'returning-collaborator','verify-revocation','owner-redownload','unchanged-document',
                'outsider-login','outsider-denial','browser-close')
        codes=[step_exit(case,stage) for stage in stages]
        self.assertEqual(len(set(codes)),len(stages))
        for code,stage in zip(codes,stages):
            self.assertIn(code,range(40,72))
            with self.assertRaises(CaseFailure) as caught:
                self.attempt(child=CalledProcessError(code,['private'],stderr=b'private'),case=case)
            self.assertEqual(caught.exception.args,('client-exit',stage))

    def test_firefly_ledger_never_attributes_its_failures_to_the_importer(self):
        from failure_steps import known_step
        case=('firefly-iii','web')
        for target,stage in ((('firefly-iii','web-importer'),'duplicate'),(('mastodon','web'),'recipient-reply')):
            self.assertTrue(known_step(target,stage))
            self.assertFalse(known_step(case,stage))
            self.assertEqual(step_exit(target,stage),1)
            self.assertIsNone(client_step(target,1))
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

    def test_phone_browser_substage_only_refines_the_current_action(self):
        from actions import exit_step
        from bound_client import failure_label
        from failure_steps import step_exit
        with tempfile.TemporaryDirectory() as directory:
            env={'PW_SITE':directory}
            for app,parent,label in [('element','issuer-enrollment','enroll-consent'),
                                     ('livekit','issuer-enrollment','enroll-mas'),
                                     ('mastodon','issuer-enrollment','enroll-callback'),
                                     ('homeassistant','device-confirmation','device-issuer'),
                                     ('seafile','revoke-grant','withdraw-receipt')]:
                case=(app,'stock-android')
                marker=Path(directory)/'client-phase'
                marker.write_text(label+'\n')
                self.assertEqual(failure_label(env,case,parent),label)
                self.assertEqual(exit_step(env,case,step_exit(case,label)),label)
                self.assertEqual(failure_label(env,case,'emulator-start'),'emulator-start')
                marker.write_text(label+'\nextra\n')
                self.assertEqual(failure_label(env,case,parent),parent)

    def test_android_boot_diagnostics_are_fixed_and_phone_only(self):
        from actions import exit_step
        import failure_steps as steps
        from failure_steps import known_step
        case=('livekit','stock-android')
        labels=[*steps.phone_stages(case[0]),'additional-phase','second-extra']
        with patch.object(steps,'phone_stages',return_value=labels):
            extended=steps.codec(case,steps._steps[case])
        with patch.dict(steps._codecs,{case:extended}),tempfile.TemporaryDirectory() as directory:
            env={'PW_SITE':directory}
            for label in labels[-2:]:
                self.assertEqual(step_exit(case,label),1)
                self.assertIsNone(client_step(case,1))
                (Path(directory)/'client-phase').write_text(label+'\n')
                self.assertEqual(exit_step(env,case,1),label)
                for code in (0,119,125,-9,137):self.assertIsNone(exit_step(env,case,code))
                self.assertIsNone(exit_step(env,('livekit','web'),1))
            (Path(directory)/'client-phase').write_text('untrusted\n')
            self.assertIsNone(exit_step(env,case,1))
        for app in ('mastodon','homeassistant','jellyfin','element','livekit','seafile'):
            case=(app,'stock-android')
            for label in ('apk-admission','emulator-adb','emulator-boot','emulator-exited','emulator-browser',
                          'browser-signature','browser-install','browser-role','browser-resolution',
                          'emulator-settings','emulator-trust','emulator-install','trust-security','trust-credentials',
                          'trust-install','trust-ca','trust-confirm','trust-pin','trust-field','trust-focus','trust-documents','trust-file','trust-return',
                          'trust-settings','trust-systemui','trust-picker','trust-other',
                          'trust-source','trust-storage','trust-copy','trust-index','template-lock','template-stop','template-clean',
                          'template-start','template-env','template-setup','template-seal','template-entry','template-runtime',
                          'template-trust','template-readback','chrome-native','chrome-setup','chrome-trust','chrome-no-tree','chrome-security'):
                code=step_exit(case,label)
                self.assertTrue(known_step(case,label))
                self.assertEqual(client_step(case,code),label)
                self.assertEqual([i for i in range(256) if client_step(case,i)==label],[code])
                self.assertFalse(known_step((app,'web'),label))
                if code>=72:self.assertIsNone(client_step((app,'web'),code))
            self.assertEqual(step_exit(case,'browser-install private'),1)
            self.assertIsNone(client_step(case,119))
        self.assertEqual(step_exit(('unknown','stock-android'),'browser-role'),1)
        from android_ui import tab_failure
        for app in ('element','livekit','mastodon','seafile'):
            case=(app,'stock-android')
            tab='element' if app=='livekit' else app
            labels=[tab_failure(tab,rc) for rc in range(256)]
            self.assertIsNone(labels[0]);self.assertIsNone(labels[119])
            self.assertIn('tab-otp',labels);self.assertIn('tls-state',labels)
            for label in filter(None,labels):
                stage='phone-'+label if app=='livekit' and not label.startswith('tls-') else label
                self.assertEqual(client_step(case,step_exit(case,stage)),stage)
                self.assertFalse(known_step((app,'web'),stage))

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

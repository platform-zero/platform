"""Offline checks of the host action boundaries, without running a client."""
from contextlib import contextmanager
from subprocess import CalledProcessError, DEVNULL, TimeoutExpired
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from actions import action
from pair import CaseFailure, FixtureConflict


class ActionPhases(unittest.TestCase):
    def attempt(self, before=None, child=None, after=None):
        @contextmanager
        def handoff(index, suite):
            self.assertEqual(suite, 'sogo-sso')
            if before:
                raise before
            try:
                yield {}
            finally:
                if after:
                    raise after
        site = SimpleNamespace(handoff=handoff, disjoint=True, files=True, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False)
        with patch('actions.subprocess.run', side_effect=child) as run:
            try:
                action(site, ('sogo', 'web'), '/unused', '/unused')
            finally:
                self.assertEqual(run.call_count, int(not before))
                if run.called:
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

    def test_admission_and_success_remain_distinct(self):
        with self.assertRaises(FixtureConflict) as caught:
            self.attempt(before=FixtureConflict('site-owner'))
        self.assertEqual(caught.exception.args, ('site-owner',))
        self.attempt()

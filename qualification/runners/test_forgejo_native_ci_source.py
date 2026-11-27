"""Fail-closed source regression; core alone runs tests and native effects."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('forgejo_native_source',
    Path(__file__).with_name('forgejo-native.py'))
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


class ForgejoJobSourceTest(unittest.TestCase):
    def test_missing_verified_original_job_refuses_before_install_mutation(self):
        calls = []

        class Client:
            def __init__(self, context, phase):
                self.owner = {'username': 'owner'}
                self.outsider = {'username': 'outsider'}

            def request(self, *args, **kwargs):
                calls.append((args, kwargs))
                raise AssertionError('unverified job must not start original repository effects')

        old = source.assert_case
        source.assert_case = lambda request, *args: ('INSTALL', source.NATIVE)
        try:
            with self.assertRaises((KeyError, ValueError)):
                source.execute({'invocation': {'binding': {'phase': 'INSTALL'}}, 'context': {}},
                               client_factory=Client)
        finally:
            source.assert_case = old
        self.assertEqual([], calls)


if __name__ == '__main__':
    unittest.main()

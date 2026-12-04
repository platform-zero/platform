"""Pure fault tests for the durable original Alertmanager silence contract.

Core alone runs these tests; this module performs no HTTP, Podman or VM effects.
"""
import unittest
from alertmanager_restore_fixture import source, original_silence, restored_case


class DurableAlertmanagerSourceTest(unittest.TestCase):
    oracle = staticmethod(original_silence)

    def restore(self, oracle, row, bad_original=False):
        with restored_case(oracle, row, bad_original) as (request, client):
            result = source.workflow(request, client)
            self.assertEqual(result['oracle'], oracle)
            self.assertEqual([call[2] for call in client.calls], ['GET', 'GET', 'GET'])
            self.assertEqual(client.calls[1][3], '/api/v2/silence/' + oracle['silenceId'])
            self.assertTrue(result['assertions']['alert-delivery'])
            self.assertTrue(result['assertions']['alert-resolution'])
            self.assertFalse(any(call[2] == 'POST' for call in client.calls))

    def test_same_silence_survives_without_original_alert_replay(self):
        oracle, row = self.oracle()
        self.restore(oracle, row)

    def test_new_or_changed_silence_is_not_original(self):
        oracle, row = self.oracle()
        for field, value in [('id', '00000000-1234-1234-1234-123456789abc'),
                             ('matchers', [{'name': 'case', 'value': 'other',
                                            'isRegex': False, 'isEqual': True}]),
                             ('status', {'state': 'expired'})]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.restore(oracle, dict(row, **{field: value}))

    def test_incomplete_original_resolution_cannot_be_carried_as_restored_delivery(self):
        oracle, row = self.oracle()
        with self.assertRaises(ValueError):
            self.restore(oracle, row, bad_original=True)

    def test_untrusted_oracle_never_reconstitutes_source_alert(self):
        oracle, row = self.oracle()
        oracle['kind'] = 'alertmanager-original-synthetic'
        with self.assertRaises(ValueError):
            self.restore(oracle, row)


if __name__ == '__main__':
    unittest.main()

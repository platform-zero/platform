"""Source-only fault checks for both original private-search phases; no native effects."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs


PATH = Path(__file__).with_name('searxng-native.py')
spec = importlib.util.spec_from_file_location('a12_searxng_native_contract', PATH)
search = importlib.util.module_from_spec(spec)
spec.loader.exec_module(search)


class OriginalSearchContract(unittest.TestCase):
    rows = [
        {'title': 'Otter astronomy', 'url': 'https://example.invalid/fixture/stars', 'content': 'otter stars'},
        {'title': 'Otter habitat', 'url': 'https://example.invalid/fixture/otter', 'content': 'otter habitat'},
    ]

    def request(self, phase, oracle=None):
        return {'invocation': {'serviceId': 'searxng', 'variant': 'NATIVE', 'surface': 'HEADLESS',
                'binding': {'phase': phase}}, 'context': {}, 'sourceOracle': oracle,
                'artifactDirectory': '/case'}

    def execute(self, request, rows=None, format_denial=403, public_rows=None):
        class Native:
            def __init__(self, *_, request=None):
                pass

            def request(self, method, path, data, headers):
                assert method == 'POST' and path == '/search'
                query = parse_qs(data.decode())
                if query['format'] == ['csv']:
                    return format_denial, b'', {}
                return 200, json.dumps({'results': public_rows if query['q'][0].startswith('intentional-')
                    else (rows if rows is not None else OriginalSearchContract.rows)}).encode(), {}

        with patch.object(search.a, 'qclient_gate'), patch.object(search.a, 'startup') as startup, \
                patch.object(search.a, 'Https', Native), patch.object(search.a, 'complete',
                    side_effect=lambda _request, oracle, proof, _kind: (oracle, proof)):
            result = search.execute(request)
            self.assertEqual(startup.call_count, 1 if request['invocation']['binding']['phase'] == 'RESTORE' else 0)
            return result

    def test_install_records_the_exact_original_corpus(self):
        oracle, proof = self.execute(self.request('INSTALL'))
        self.assertEqual(oracle['originalRecords'], [list(row) for row in [
            ('Otter astronomy', 'https://example.invalid/fixture/stars', 'otter stars'),
            ('Otter habitat', 'https://example.invalid/fixture/otter', 'otter habitat')]])
        self.assertEqual(proof['publicEngineCount'], 0)
        self.assertEqual(proof['disallowedFormatStatus'], 403)

    def test_restore_requires_source_oracle_and_refuses_changed_records(self):
        oracle, _ = self.execute(self.request('INSTALL'))
        self.assertEqual(self.execute(self.request('RESTORE', oracle))[0], oracle)
        with self.assertRaises(ValueError):
            self.execute(self.request('RESTORE', oracle), rows=[dict(self.rows[0], content='recreated')])
        with self.assertRaises(ValueError):
            self.execute(self.request('RESTORE', oracle), format_denial=200)
        with self.assertRaises(ValueError):
            self.execute(self.request('RESTORE', oracle), public_rows=self.rows)


if __name__ == '__main__':
    unittest.main()

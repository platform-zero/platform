"""MAS-only source controls. Never run a browser, open case state or create a receipt."""
import importlib.util
import json
import re
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SUITE = Path(__file__).resolve().parents[1]
SERVICE = 'matrix-authentication-service'
MANIFEST = json.loads((SUITE / 'cases/manifest.json').read_text())
# This is the generation adapter, not the distinct check-only appliance row.
ROW, = (r for r in MANIFEST['cases']
        if (r['serviceId'], r['surface'], r['variant']) == (SERVICE, 'WEB', 'BROWSER'))
SPEC = importlib.util.spec_from_file_location('mas_browser', SUITE / ROW['adapter'])
ADAPTER = importlib.util.module_from_spec(SPEC)
with patch.object(sys, 'path', [str(SUITE / 'runners'), *sys.path]):
    SPEC.loader.exec_module(ADAPTER)
    import matrix_qualified as matrix


def invocation():
    return {**{k: ROW[k] for k in ('serviceId', 'surface', 'variant', 'journey')},
            'requiredAssertions': ROW['assertions'], 'invocationId': 'case-' + 'a' * 36,
            'binding': {'phase': 'INSTALL', 'generationId': 'q-abcdef123456'}}


class EntryBinding(unittest.TestCase):
    def invoke(self, case, admitted):
        request = {'invocation': case}
        with patch.object(sys, 'argv', ['adapter', '--request', 'unused', '--result', 'unused']), \
             patch.object(ADAPTER, 'private_file') as file, patch.object(ADAPTER, 'execute') as execute:
            file.return_value.read_text.return_value = json.dumps(request)
            if admitted:
                ADAPTER.main()
                execute.assert_called_once_with(request, Path('unused'))
            else:
                with self.assertRaisesRegex(SystemExit, '^Matrix adapter failed: ValueError$'):
                    ADAPTER.main()
                execute.assert_not_called()

    def test_only_intended_matrix_case_delegated(self):
        self.invoke(invocation(), True)
        for changes in ({'serviceId': 'element'}, {'serviceId': 'keycloak'},
                        {'surface': 'HEADLESS', 'variant': 'NATIVE'}, {'journey': 'other'}):
            with self.subTest(changes=changes):
                self.invoke(dict(invocation(), **changes), False)


class ReachedArtifactChecks(Exception):
    """Sentinel just after the historical canonical URL/phase/assertion admission gate."""


class LogicalSelector(unittest.TestCase):
    def assert_reaches_artifact_checks(self, url):
        request = dict(schemaVersion=1, invocation=invocation(), context={}, url=url,
                       sourceOracle=None, artifactDirectory='never-opened')
        with patch.object(matrix, 'Path', side_effect=ReachedArtifactChecks), \
             self.assertRaises(ReachedArtifactChecks):
            matrix.canonical_execute(request, None)

    def test_original_mas_selector(self):
        self.assert_reaches_artifact_checks('https://matrix-auth.datamancy.net/')

    @(unittest.expectedFailure if ROW['url'] == 'https://login.datamancy.net/' else lambda f: f)
    def test_declared_selector_reaches_same_gate(self):
        self.assert_reaches_artifact_checks(ROW['url'])


class GuestTotpPolicy(unittest.TestCase):
    def setUp(self):
        realm = (SUITE.parent / 'src/main/kotlin/net/datamancy/platform/IdentityRuntime.kt').read_text()
        probe = (SUITE / 'scripts/MatrixIdentityBrowserProbe.java').read_text()
        self.realm_algorithm, = re.findall(r'put\("otpPolicyAlgorithm", "(\w+)"\)', realm)
        self.probe_algorithm, = re.findall(r'Mac mac=Mac.getInstance\("(\w+)"\)', probe)

    @unittest.expectedFailure  # do not reuse the historical OTP routine for the guest
    def test_browser_otp_matches_commissioned_realm(self):
        self.assertEqual(self.realm_algorithm, self.probe_algorithm)


if __name__ == '__main__':
    unittest.main()

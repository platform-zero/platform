#!/usr/bin/python3
"""Pure selected-r9 authority regressions; no native clients or subprocesses."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

RUNNERS = Path(__file__).resolve().parent
sys.path.insert(0, str(RUNNERS))


def adapter(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_').removesuffix('.py'), RUNNERS / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SelectedR9GraphTest(unittest.TestCase):
    def setUp(self):
        self.matrix = adapter('matrix_qualified.py')
        self.android = adapter('matrix_android_qualified.py')
        self.generation = 'q-abcdef012345'
        self.graph = {'indexSha256': 'a' * 64, 'manifestSha256': 'b' * 64}
        self.manifest = {'name': self.generation + '-v2', 'store': 'CANONICAL_V2',
            'fragmentBinding': {'recipe': 'canonical-shared-core-v3', 'phase': 'INSTALL',
                'resources': {'fragments/v3/canonical/r9/index.yaml': 'a' * 64,
                    'fragments/v3/canonical/r9/manifest.yaml': 'b' * 64,
                    'fragments/v3/matrix-authentication-service/r3/fragment.yaml': 'c' * 64,
                    'fragments/v3/livekit/r1/fragment.yaml': 'd' * 64}}}
        self.context = {'selectedR9Graph': self.graph}

    def test_matrix_rejects_active_r7_and_wrong_phase(self):
        self.assertEqual(self.matrix.selected_r9(self.manifest, self.generation, self.context, 'INSTALL'),
                         self.generation + '-v2')
        changed = json.loads(json.dumps(self.manifest)); changed['fragmentBinding']['phase'] = 'RESTORE'
        with self.assertRaises(ValueError):
            self.matrix.selected_r9(changed, self.generation, self.context, 'INSTALL')
        changed = json.loads(json.dumps(self.manifest)); changed['fragmentBinding']['recipe'] = 'canonical-release-v2'
        with self.assertRaises(ValueError):
            self.matrix.selected_r9(changed, self.generation, self.context, 'INSTALL')
        changed = json.loads(json.dumps(self.manifest)); changed['fragmentBinding']['resources'][
            'fragments/v3/canonical/r9/index.yaml'] = 'e' * 64
        with self.assertRaises(ValueError):
            self.matrix.selected_r9(changed, self.generation, self.context, 'INSTALL')

    def test_mail_and_sogo_refuse_unselected_graph_before_native_probe(self):
        mail = adapter('mailserver-native.py')
        sogo = adapter('sogo-native.py')
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'manifest.json'
            wrong = json.loads(json.dumps(self.manifest))
            wrong['fragmentBinding']['resources']['fragments/v3/canonical/r9/index.yaml'] = 'f' * 64
            file.write_text(json.dumps(wrong)); file.chmod(0o600)
            context = {'manifest': {'path': str(file), 'sha256': mail.digest(file.read_bytes())},
                       'canonicalRecipe': 'canonical-shared-core-v3', 'selectedR9Graph': self.graph,
                       'phase': 'INSTALL'}
            with self.assertRaises(ValueError):
                mail.canonical_identity(context, {'generationId': self.generation, 'phase': 'INSTALL'})
            with self.assertRaises(ValueError):
                sogo.observed_client(context, self.generation)

    def test_sogo_poststart_receipts_are_case_local_not_deployment_manifest_siblings(self):
        source = (RUNNERS / 'sogo-native.py').read_text()
        self.assertIn("proof_file.parent == Path(context['artifactDirectory'])", source)
        self.assertIn("receipt_file.parent == Path(context['artifactDirectory'])", source)
        self.assertNotIn("proof_file.parent == Path(context['manifest']['path']).parent", source)
        self.assertNotIn("receipt_file.parent == Path(context['manifest']['path']).parent", source)

    def test_android_checks_same_pinned_target_not_historical_alias(self):
        raw = json.dumps(self.manifest).encode()
        context = dict(self.context, manifest={'path': '/protected/manifest.json',
            'sha256': self.android.sha(raw)})
        with patch.object(self.android, 'private', return_value=raw):
            self.assertEqual(self.android.selected_r9_member(context, self.generation, 'INSTALL'),
                             self.generation + '-v2')
            with self.assertRaises(ValueError):
                self.android.selected_r9_member(context, self.generation, 'RESTORE')
            wrong = dict(context, selectedR9Graph={'indexSha256': 'e' * 64,
                                                    'manifestSha256': 'b' * 64})
            with self.assertRaises(ValueError):
                self.android.selected_r9_member(wrong, self.generation, 'INSTALL')


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Offline tests for registry manifest resolution without mutable image copies."""
import importlib.util
import json
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('resolve', Path(__file__).resolve().parents[1] / 'resolve-upstream-candidates.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class Resolver(unittest.TestCase):
    def setUp(self):
        def raw(x):
            return json.dumps(x, separators=(',', ':')).encode()
        self.repo = 'registry.example/test/fixture'
        self.ref = self.repo + ':2.5.1'
        self.record = {'product': 'fixture', 'reference': self.ref, 'source': 'https://example.test/2.5.1'}
        self.config = raw({'os': 'linux', 'architecture': 'amd64'})
        manifest = raw({'config': {'digest': mod.digest(self.config), 'size': len(self.config)}})
        self.id = mod.digest(manifest)
        self.pin = self.repo + '@' + self.id
        self.raw = raw
        self.manifest = manifest
        self.responses = {(self.ref, False): raw({'manifests': [{'digest': self.id, 'platform': {'os': 'linux', 'architecture': 'amd64'}},
                {'digest': 'sha256:' + '0'*64, 'platform': {'os': 'unknown', 'architecture': 'unknown'}}]}),
                (self.pin, False): manifest, (self.pin, True): self.config}

    def fetch(self, ref, *, config=False):
        return self.responses[ref, config]

    def test_index_selects_only_target_and_pins_config(self):
        result = mod.resolve(self.record, self.fetch)
        self.assertEqual(result['pinnedImage'], self.pin)
        self.assertEqual(result['imageId'], mod.digest(self.config).split(':')[1])
        self.assertEqual(result['selectedManifestDigest'], self.id)
        self.assertEqual(len(result['repoDigests']), 2)

    def test_single_manifest(self):
        self.responses[self.ref, False] = self.manifest
        self.assertEqual(mod.resolve(self.record, self.fetch)['repoDigests'], [self.pin])

    def test_does_not_trust_mismatched_registry_bytes(self):
        for path in [(self.pin, False), (self.pin, True)]:
            with self.subTest(path=path):
                prev = self.responses[path]
                self.responses[path] = prev + b'\n'
                with self.assertRaisesRegex(ValueError, 'bytes differ'):
                    mod.resolve(self.record, self.fetch)
                self.responses[path] = prev

    def test_rejects_ambiguous_amd64_and_floating_reference(self):
        record = json.loads(self.responses[self.ref, False])
        record['manifests'].append(record['manifests'][0])
        self.responses[self.ref, False] = self.raw(record)
        with self.assertRaisesRegex(ValueError, 'exactly one'):
            mod.resolve(self.record, self.fetch)
        with self.assertRaisesRegex(ValueError, 'explicit versioned'):
            mod.resolve({**self.record, 'reference': self.repo + ':latest'}, self.fetch)


if __name__ == '__main__':
    unittest.main()

"""Unit-only: no browser, native runtime, TLS connection or application is invoked."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('matrix_qualified', Path(__file__).resolve().parents[1] / 'runners/matrix_qualified.py')
m = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(m)


class MatrixQualifiedTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.root.chmod(0o700)

    def private(self, name, value):
        path = self.root / name; m.save(path, value); return path

    def item(self, process, name='q-test-matrix'):
        return {'Id': name + '-' + process, 'Name': '/p0v3-live-' + name + '-' + process,
                'Config': {'Labels': {'io.p0v3.private-deployment': name}, 'Cmd': [], 'Env': []},
                'HostConfig': {'PortBindings': {}}, 'State': {'Running': True, 'Pid': 42},
                'NetworkSettings': {'Networks': {'p0v3-live-' + name + '-net': {'IPAddress': '10.0.0.2'}}}}

    def manifest(self, name='q-test-matrix'):
        return {'name': name, 'processes': [{'id': p, 'command': []} for p in ('identity', 'auth', 'element', 'synapse', 'postgres')]}

    def test_private_files_links_permissions_and_tool_pins(self):
        path = self.private('input.json', {'synthetic': True})
        self.assertEqual(path, m.private_file(path))
        self.assertEqual(str(path), m.tool({'path': str(path), 'sha256': m.digest(path)}))
        with self.assertRaises(ValueError): m.tool({'path': str(path), 'sha256': '0' * 64})
        link = self.root / 'link'; link.symlink_to(path)
        with self.assertRaises(ValueError): m.private_file(link)
        hard = self.root / 'hard'; os.link(path, hard)
        with self.assertRaises(ValueError): m.private_file(path)
        hard.unlink(); path.chmod(0o644)
        with self.assertRaises(ValueError): m.private_file(path)
        with self.assertRaises(FileExistsError): m.save(path, {})

    def test_topology_requires_source_stopped_and_bootstraps_retired(self):
        manifest = self.manifest(); source = {'sourceDeployment': 'q-source-matrix', 'sourceContainers': {'element': 'old'}}
        def inspect(name, process):
            item = self.item(process, name)
            if name == 'q-source-matrix': item.update(Id='old', State={'Running': False, 'Pid': 0})
            return item
        listed = SimpleNamespace(stdout='\n'.join('q-test-matrix-' + p['id'] for p in manifest['processes']))
        with patch.object(m, 'inspect', side_effect=inspect), patch.object(m, 'run_json', return_value=[{'internal': True}]), \
             patch.object(m.subprocess, 'run', return_value=listed):
            m.topology(manifest, 'q-test', source)
            bad = copy.deepcopy(manifest); bad['processes'].append({'id': 'init', 'oneShot': True})
            with self.assertRaises(ValueError): m.topology(bad, 'q-test', source)
            source['sourceContainers']['element'] = 'wrong'
            with self.assertRaises(ValueError): m.topology(manifest, 'q-test', source)
        with patch.object(m, 'inspect', side_effect=lambda name, p: self.item(p, name)), patch.object(m, 'run_json', return_value=[{'internal': True}]), \
             patch.object(m.subprocess, 'run', return_value=listed):
            source['sourceContainers']['element'] = 'q-source-matrix-element'
            with self.assertRaises(ValueError): m.topology(manifest, 'q-test', source)

    def test_inspect_rejects_foreign_deployment_and_host_ports(self):
        item = self.item('element')
        with patch.object(m, 'run_json', return_value=[item]): self.assertEqual(item, m.inspect('q-test-matrix', 'element'))
        item['HostConfig']['PortBindings'] = {'8443/tcp': [{}]}
        with patch.object(m, 'run_json', return_value=[item]), self.assertRaises(ValueError): m.inspect('q-test-matrix', 'element')

    def test_mas_subject_binding_uses_actual_database_rows_not_token_claim_alone(self):
        subject = '01J00000000000000000000000'
        def ulid(value):
            number = 0
            for char in value: number = number * 32 + '0123456789ABCDEFGHJKMNPQRSTVWXYZ'.index(char)
            return str(m.uuid.UUID(int=number))
        subjects = {who: {'masSubject': subject, 'upstreamSubject': 'upstream-' + who} for who in ('owner', 'reader')}
        rows = '\n'.join('\t'.join((who, 'upstream-' + who, ulid('01HFVBY12TMNTYTBV8W921M5FA'), ulid(subject), 'f')) for who in subjects)
        with patch.object(m.subprocess, 'run', return_value=SimpleNamespace(stdout=rows)) as run:
            self.assertTrue(m.mas_subjects('q-test-matrix', subjects)); self.assertIn('psql', run.call_args.args[0])
        for bad in (rows.replace('upstream-reader', 'foreign'), rows.replace('\tf', '\tt'), rows + '\n' + rows.splitlines()[0]):
            with patch.object(m.subprocess, 'run', return_value=SimpleNamespace(stdout=bad)), self.assertRaises(ValueError):
                m.mas_subjects('q-test-matrix', subjects)
        with self.assertRaises(ValueError): m.mas_subjects('q-test-matrix', {})

    def test_empty_native_initializer_ledger_only(self):
        item = self.item('element'); item['Config']['Labels']['io.p0v3.runtime-fingerprint'] = 'a' * 64
        m.restore_ledger(self.root, {'element': item})
        unsigned = json.dumps({'fingerprint': 'a' * 64}, separators=(',', ':'))
        ledger = {'fingerprint': 'a' * 64, 'checksum': m.hashlib.sha256(unsigned.encode()).hexdigest()}
        path = self.root / 'runtime.jobs'; path.write_text(json.dumps(ledger, separators=(',', ':'))); path.chmod(0o600)
        m.restore_ledger(self.root, {'element': item})
        ledger['started'] = ['bootstrap']; path.write_text(json.dumps(ledger))
        with self.assertRaises(ValueError): m.restore_ledger(self.root, {'element': item})
        path.unlink(); (self.root / 'runtime.jobs.tmp').write_text('uncertain')
        with self.assertRaises(ValueError): m.restore_ledger(self.root, {'element': item})


if __name__ == '__main__':
    unittest.main()

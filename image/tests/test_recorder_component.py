"""Offline controls for the separate synthetic Recorder VM; never boot an image."""
import ast
import base64
import gzip
import re
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
RECORDER = runpy.run_path(str(HERE/'test-recorder-ovmf.py'))
from ovmf_test import diagnostics


class RecorderComponent(unittest.TestCase):
    def test_fixed_markers_only(self):
        project = RECORDER['project']
        for raw in ('not a receipt', 'RECORDER STEP register token', 'RECORDER STEP foreign', 'RECORDER RESULT OK',
                    'RECORDER RESULT FAIL abc', 'RECORDER RESULT OK other', 'NOTRECORDER RESULT OK return'):
            self.assertIsNone(project(raw))
        for accepted in ('RECORDER RESULT OK install', 'RECORDER RESULT OK return',
                         'RECORDER RESULT FAIL 134', 'RECORDER STEP negative-config'):
            self.assertEqual(project('prefix: '+accepted), accepted)
            self.assertEqual(accepted.startswith('RECORDER RESULT '), 'STEP' not in accepted)

    def test_refuse_relative_image_before_preparation(self):
        with tempfile.TemporaryDirectory() as p:
            out = Path(p)/'not-created'
            with self.assertRaisesRegex(RuntimeError, 'canonical paths'):
                RECORDER['run'](Path('.'), '0'*64, 'oidc', out)
            self.assertFalse(out.exists())

    def test_bounded_component_observer(self):
        script = HERE/'recorder-guest.sh'
        text = script.read_text()
        subprocess.run(['bash','-n',script],check=True)
        self.assertEqual(set(re.findall(r'^\s*step ([\w-]+)$', text, re.M)), RECORDER['STEPS'])
        core = text.split('core() {')[1].split('refuse() {')[0]
        self.assertIn('"$proof/hosts:/etc/hosts:ro,rprivate"', core)
        self.assertIn('127.0.0.1 localhost postgres', text)
        self.assertLess(text.index('step resolver'), text.index('step register'))
        self.assertIn('CONTAINERS_STORAGE_CONF=$store/storage.conf',text)
        self.assertLess(text.index('step signal-ready'), text.index('stop "$ha"'))
        self.assertEqual(text.count('stop "$ha"'),1)
        self.assertIn('"end" IS NOT NULL AND closed_incorrect IS FALSE',text)
        blocks = text.split("<<'PY'\n")[1:]
        self.assertGreaterEqual(len(blocks), 4)
        for block in blocks:
            ast.parse(block.split('\nPY\n')[0])
        for phase in ('install','return'):
            args = diagnostics(phase, script, 540, observer_args=('oidc',), independent=True, hold_prepare=True)
            payload = {x.split(':',1)[1].split('=',1)[0]:base64.b64decode(x.split(':',1)[1].split('=',1)[1])
                       for x in args if x.startswith('type=11,value=io.systemd.credential.binary:')}
            self.assertIn(b'ExecStart=/usr/bin/sleep 3600', payload['systemd.unit-dropin.p0-site-prepare.service'])
            self.assertIn(f'p0-cold-script {phase} oidc'.encode(), payload['systemd.extra-unit.p0-cold-observe.service'])
            original = gzip.decompress(payload['p0-cold-body']) if 'p0-cold-body' in payload else payload['p0-cold-script']
            self.assertEqual(original, script.read_bytes())
            self.assertLess(sum(map(len,args)), 60 * 1024)

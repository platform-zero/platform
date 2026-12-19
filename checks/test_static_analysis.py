"""Exercise the static gate without invoking analyzers or compiling product sources."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import static_analysis as gate


class StaticGate(unittest.TestCase):
    def test_offline_gate_rejects_failures_and_empty_reports(self):
        runner = gate.runner
        index = json.loads((runner.HERE / 'cases.json').read_text())
        suite, = [s for s in runner.suites(index) if s.engine == 'static']
        for target in ('offline', 'all-offline', 'doctor'):
            self.assertTrue(runner.select(suite, target))
        self.assertFalse(runner.select(suite, 'runtime'))
        self.assertEqual(runner.command(suite)[-2:], ['static', '--json'])
        report = dict(target='static', status='ok', checks=[])
        with self.assertRaises(ValueError):
            runner.evidence(suite, None, json.dumps(report))
        report['checks'].append(dict(name='ruff', status='failed'))
        with self.assertRaises(ValueError):
            runner.evidence(suite, None, json.dumps(report))
        report['status'] = 'incomplete'
        result = runner.evidence(suite, None, json.dumps(report))
        self.assertEqual(runner.reconcile(suite.cases, result), 'failed')

    def test_shebang_and_nonexecuting_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'client').write_text('#!/usr/bin/python3 -IB\nraise SystemExit(1)')
            (root / 'peer').write_text('#!/bin/bash\nexit 1')
            groups = gate.selections(root, ['client', 'peer', 'test.cjs', 'not-python.pyc'])
            self.assertEqual(groups['python'], ['./client'])
            self.assertEqual(groups['shell'], ['./peer'])
            self.assertEqual(groups['javascript'], ['./test.cjs'])

    def test_json_rejects_nested_duplicates_and_constants(self):
        gate.strict_json('{"x": [{"k": 1}, {"k": 2}]}')
        for text in ('{"x": {"key": 1, "key": 2}}', '[NaN]', 'false true'):
            with self.assertRaises(ValueError):
                gate.strict_json(text)

    def test_nonzero_or_warning_blocks_and_clean_output_passes(self):
        with patch.object(gate.runner, 'missing', return_value=False), patch.object(gate.subprocess, 'Popen') as popen:
            proc = popen.return_value
            for tool, code, output, status in [
                ('ruff', 0, b'All checks passed!\n', 'passed'),
                ('shellcheck', 1, b'warning', 'failed'),
                ('ruff', 2, b'bad options', 'error'),
                ('eslint', 1, b'', 'error'),
                ('gradle', 0, b'w: file:///src/A.kt:10: warning\nBUILD SUCCESSFUL', 'failed'),
                ('gradle', 0, b'BUILD SUCCESSFUL', 'passed'),
                ('php', 0, b'No syntax errors detected in ./a.php\n', 'error'),
            ]:
                proc.returncode = code
                proc.communicate.return_value = (output, None)
                result = gate.execute(tool, [tool, '-n', '-l', './a.php', './b.php'], Path('/src'), Path('/tmp'))
                self.assertEqual(result['status'], status, tool)

    def test_secret_report_never_echoes_matches(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(gate.runner, 'missing', return_value=False), \
                patch.object(gate.subprocess, 'Popen') as popen:
            tmp = Path(directory)
            proc = popen.return_value
            proc.returncode = 1
            proc.communicate.return_value = (b'private diagnostic', None)
            (tmp / 'secrets.json').write_text(json.dumps([
                {'File': 'p', 'StartLine': 1, 'RuleID': 'example', 'Match': 'private data'}]))
            result = gate.execute('gitleaks', ['gitleaks'], tmp, tmp)
            self.assertEqual(result['diagnostics'], ['p:1: example'])
            self.assertNotIn('private', str(result))
            self.assertEqual(result['status'], 'failed')

    def test_missing_tools_and_empty_selection_do_not_pass(self):
        with patch.object(gate.runner, 'missing', return_value=True):
            rows = gate.collect(Path('/src'), ['a.py'], Path('/tmp'))
            statuses = {row['name']: row['status'] for row in rows}
            self.assertEqual(statuses['ruff'], 'blocked')
            self.assertEqual(statuses['eslint'], 'error')
            self.assertNotIn('passed', statuses.values())

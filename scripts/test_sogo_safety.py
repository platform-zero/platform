import ast
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


class SogoProbeSafetyTest(unittest.TestCase):
    script = Path(__file__).with_name('sogo_journal_fixture.py')


    def test_exclusive_durable_intents_cannot_be_replayed(self):
        spec = importlib.util.spec_from_file_location('sogo_probe_unit', self.script)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'intent'
            module.durable(path, {'state': 'uncertain'}, exclusive=True)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                module.durable(path, {'state': 'replay'}, exclusive=True)
            self.assertEqual(original, path.read_bytes())
            receipt = Path(directory) / 'receipt'
            module.durable(receipt, {'passed': False})
            self.assertFalse(json.loads(receipt.read_text())['passed'])


if __name__ == '__main__':
    unittest.main()

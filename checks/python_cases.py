"""Isolated unittest adapter. Import one reviewed file, never run its CLI."""

import importlib.util
import json
import sys
import unittest
from pathlib import Path


class Result(unittest.TextTestResult):
    def __init__(self, *args):
        super().__init__(*args)
        self.started = []

    def startTest(self, test):
        self.started.append(test.id().split(".", 1)[1])
        super().startTest(test)


def main(source, report, selected):
    sys.path.insert(0, str(source.parent))
    # unittest.mock resolves dotted patch targets through pkgutil, which
    # requires an identifier even for a module loaded by explicit path.
    spec = importlib.util.spec_from_file_location(source.stem.replace("-", "_"), source)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except (unittest.SkipTest, ModuleNotFoundError) as exc:
        report.write_text(json.dumps({"blocked": str(exc)}))
        return 1
    suite = unittest.defaultTestLoader.loadTestsFromNames(selected, module)
    result = unittest.TextTestRunner(resultclass=Result).run(suite)
    skipped = [f"{case}: {reason}" for case, reason in result.skipped]
    errors = result.errors + result.failures + result.expectedFailures
    failures = [str(case) for case, _ in errors] + list(map(str, result.unexpectedSuccesses))
    report.write_text(json.dumps({"observed": result.started, "skipped": skipped, "failures": failures}))
    return int(bool(skipped or failures or not result.wasSuccessful()))


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:]))

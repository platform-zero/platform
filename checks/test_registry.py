"""Self-checks for discovery and result accounting. No Gradle, guest or network."""

import json
import tempfile
import unittest
from pathlib import Path

import catalog
import runner


class Registry(unittest.TestCase):
    def test_removed_or_swapped_case_is_not_hidden_by_totals(self):
        expected = {"a.py": ["T.old"], "b.py": ["T.kept"]}
        drift = catalog.differences(expected, {"a.py": ["T.new"], "c.py": ["T.kept"]})
        self.assertEqual(set(drift), {"a.py", "b.py", "c.py"})
        self.assertEqual(drift["a.py"], {"removed": ["T.old"], "added": ["T.new"]})

    def test_empty_duplicate_missing_and_skipped_results_are_not_passes(self):
        for observed in ([], ["a"], ["a", "a"], ["a", "b", "c"]):
            self.assertEqual(runner.reconcile(["a", "b"], {"observed": observed}), "mismatch")
        self.assertEqual(runner.reconcile([], {"observed": []}), "mismatch")
        self.assertEqual(runner.reconcile(["a"], {"observed": ["a"], "skipped": ["reason"]}), "skipped")
        self.assertEqual(runner.reconcile(["a"], {"observed": ["a"], "failures": ["a"]}), "failed")

    def test_offline_cannot_dispatch_manual_or_namespace_actions(self):
        suites = list(catalog.suites(json.loads((catalog.HERE / "cases.json").read_text())))
        for suite in suites:
            if suite.engine == "manual" or "namespace" in suite.needs:
                for target in ("offline", "all-offline", *catalog.AREAS):
                    self.assertFalse(runner.select(suite, target), suite)
        parts = [s for s in suites if s.path.endswith("/test-guest-oci-inputs.py")]
        self.assertEqual({s.lane: len(s.cases) for s in parts}, {"offline": 11, "extended": 2})
        self.assertNotIn(
            "P0_GUEST_OCI_TEST_DIR",
            runner.environment(next(s for s in parts if s.lane == "offline"), Path(".")),
        )

    def test_hyphenated_module_runs_without_launching_cli(self):
        with tempfile.TemporaryDirectory() as d:
            source = Path(d) / "test-hyphen.py"
            source.write_text(
                "import unittest\nfrom unittest.mock import patch\nflag=False\n"
                "class T(unittest.TestCase):\n def test_a(self):\n"
                '  with patch(__name__+".flag", True): self.assertTrue(flag)\n'
                'if __name__=="__main__": raise SystemExit(99)\n'
            )
            suite = catalog.Suite(
                str(source), "registry", "offline", "python", (), catalog.python_cases(source.read_text())
            )
            self.assertEqual(runner.run(suite, False)["status"], "passed")
            source.write_text("import missing_dependency_for_suite_test\n")
            self.assertEqual(runner.run(suite, False)["status"], "blocked")
            source.write_text("raise SystemExit(0)\n")
            self.assertNotEqual(runner.run(suite, False)["status"], "passed")

    def test_script_exit_code_and_partial_run_are_independent(self):
        with tempfile.TemporaryDirectory() as d:
            program = Path(d) / "control.sh"
            suite = catalog.Suite(str(program), "registry", "extended", "script", ("bash",), ["script"])
            program.write_text("exit 2\n")
            self.assertEqual(runner.run(suite, False)["status"], "failed")
            program.write_text("exit 0\n")
            self.assertEqual(runner.run(suite, False)["status"], "passed")
            self.assertFalse(runner.select(suite, "offline"))
            self.assertTrue(runner.select(suite, "all-offline"))

    def test_stale_or_skipped_xml_never_counts(self):
        with tempfile.TemporaryDirectory() as d:
            old = Path(d) / "TEST-old.xml"
            old.write_text(
                '<testsuite><testcase classname="pkg.T" name="a()"><skipped/></testcase></testsuite>'
            )
            self.assertEqual(runner.reconcile(["T.a"], runner.junit(Path(d) / "new")), "mismatch")
            self.assertEqual(runner.reconcile(["T.a"], runner.junit(Path(d))), "failed")

    def test_node_skip_and_go_subtests(self):
        node = catalog.Suite("file", "guest", "offline", "node", (), ["case"])
        with self.assertRaises(ValueError):
            runner.evidence(node, Path("."), "# Subtest: case\n# tests 1\n# pass 0\n# skipped 1\n")
        go = catalog.Suite("file", "guest", "offline", "go", (), ["TestA"])
        raw = "\n".join(json.dumps({"Action": "pass", "Test": t}) for t in ("TestA/sub", "TestA"))
        self.assertEqual(runner.evidence(go, Path("."), raw)["observed"], ["TestA"])

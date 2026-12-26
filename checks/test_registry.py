"""Self-checks for discovery and result accounting. No Gradle, guest or network."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import catalog
import runner
import runtime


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

    def test_runtime_partitions_never_fall_back_to_host(self):
        plan = catalog.suites(json.loads((catalog.HERE / "cases.json").read_text()))
        selected = [s for s in plan if runner.select(s, "runtime")]
        self.assertEqual({s.path for s in selected}, catalog.RUNTIMES.keys())
        self.assertEqual(len(selected), len(catalog.RUNTIMES))
        self.assertEqual(sum(len(s.cases) for s in selected if runtime.role(s) == "services"), 4)
        workplace = [case for s in selected if runtime.role(s) == "workplace" for case in s.cases]
        self.assertEqual(len(workplace), 11)
        self.assertIn('Store.test_linked_matrix_preserves_server_poll_and_rejects_orphan', workplace)
        for s in selected:
            self.assertFalse(runner.select(s, "offline"))
            self.assertTrue(runner.select(s, "all-offline"))
            with self.assertRaises(ValueError):
                runner.command(s)
            with patch.dict(os.environ, {}, clear=True):
                self.assertIn("CHECK_" + runtime.role(s).upper() + "_IMAGE", runtime.missing(s))

    def test_runtime_receipts_require_matching_plan_and_exact_cases(self):
        s = catalog.Suite("case", "guest", "extended", "python", (), ["Test.one"], "services/valkey")
        evidence = {"image": "c" * 64, "observed": s.cases, "exit": 0, "guestMs": 15}
        line = "CHECK-ROW 0 " + json.dumps(evidence)
        end = "CHECK-DONE " + "a" * 64
        self.assertEqual(runtime.decode([line, end], [s], end), {s.path: evidence})
        for frames in (
            [end],
            [line],
            [line, line, end],
            [line, end + "b"],
            [line.replace("ROW 0", "ROW 1"), end],
            [line.replace("Test.one", "Test.two"), end],
        ):
            with self.assertRaises(ValueError):
                runtime.decode(frames, [s], end)
        for change in ({"skipped": True}, {"observed": s.cases * 2}, {"exit": 1}):
            with patch.object(runtime, "execute", return_value={s.path: evidence | change}):
                self.assertNotEqual(runner.run_group([s])[s.path]["status"], "passed")
        with patch.object(runtime, "execute", side_effect=RuntimeError("unclean shutdown")):
            self.assertEqual(runner.run_group([s])[s.path]["status"], "error")

    def test_runtime_wrong_image_pin_refused_before_launch(self):
        with tempfile.TemporaryDirectory() as d:
            image = Path(d) / "bad.qcow2"
            image.write_bytes(b"unreviewed")
            with (
                patch.object(runtime, "settings", return_value=(str(image), "0" * 64)),
                patch.object(runtime.subprocess, "check_output") as probe,
            ):
                with self.assertRaisesRegex(ValueError, "SHA-256"), runtime.verified_image("services"):
                    self.fail("invalid pin accepted")
                probe.assert_not_called()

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

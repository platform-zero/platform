"""Offline unit tests only: no browser, Android device, service or real adapter is run."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("qualified_runner", Path(__file__).with_name("qualified-runner.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class QualifiedRunnerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="qualified-runner-unit-")
        self.root = Path(self.temp.name)
        self.artifact = self.root / "case"
        self.artifact.mkdir(mode=0o700)
        self.adapter = self.root / "adapter.py"
        self.adapter.write_text("# unit fixture; never executed\n")
        self.adapter.chmod(0o700)
        self.invocation = {"invocationId": "unit-invocation", "serviceId": "ntfy", "surface": "HEADLESS",
                           "journey": "workflow", "variant": "NATIVE", "requiredAssertions": ["readback", "denial"],
                           "binding": {"phase": "INSTALL", "generationId": "install", "trialId": "unit-trial",
                                       "candidate": {"acceptanceSha256": "a" * 64}}}
        self.env = {"P0V3_CASE_ARTIFACT_DIR": str(self.artifact), "P0V3_CASE_CONTEXT": str(self.artifact / "context.json"),
                    "P0V3_CASE_NATIVE_RESULT": str(self.artifact / "native-result.json"),
                    "P0V3_CASE_ADAPTER": str(self.adapter), "P0V3_CASE_ADAPTER_SHA256": runner.file_digest(self.adapter),
                    "P0V3_CASE_URL": "https://notify.datamancy.net/"}
        self.context = {}
        self.refresh()
        self.transform = lambda result: None

    def tearDown(self):
        self.temp.cleanup()

    def put(self, path, value):
        path.unlink(missing_ok=True)
        runner.save(path, value)

    def refresh(self):
        for key, suffix in (("invocationId", "INVOCATION_ID"), ("serviceId", "ID"), ("surface", "SURFACE"),
                            ("journey", "JOURNEY"), ("variant", "VARIANT")):
            self.env["P0V3_CASE_" + suffix] = self.invocation[key]
        self.env["P0V3_CASE_GENERATION"] = self.invocation["binding"]["generationId"]
        self.env["P0V3_CASE_PHASE"] = self.invocation["binding"]["phase"]
        self.put(self.artifact / "intent.json", self.invocation)
        self.put(self.artifact / "context.json", self.context)

    def adapter_result(self, argv, **kwargs):
        self.assertEqual(str(self.adapter), argv[0])
        self.assertEqual(["--request", str(self.artifact / "adapter-request.json"), "--result",
                          str(self.artifact / "adapter-result.json")], argv[1:])
        request = runner.load(self.artifact / "adapter-request.json")
        self.assertEqual(self.invocation, request["invocation"])
        self.assertEqual(self.context, request["context"])
        payload = {"unitFixture": "not service evidence"}
        digest = runner.save(self.artifact / "protocol.json", payload)
        result = {"schemaVersion": 1, "invocationId": self.invocation["invocationId"],
                  "assertions": {name: True for name in self.invocation["requiredAssertions"]},
                  "artifacts": {"protocol.json": digest}, "oracle": {"originalFixture": "unit-only"}}
        self.transform(result)
        runner.save(self.artifact / "adapter-result.json", result)
        return subprocess.CompletedProcess(argv, 0)

    def execute(self):
        with patch.object(runner.subprocess, "run", side_effect=self.adapter_result) as process:
            runner.run(self.env)
            self.assertEqual(1, process.call_count)
        return runner.load(self.artifact / "native-result.json")

    def test_native_and_browser_dispatch_bind_exact_case(self):
        self.invocation.update(surface="WEB", variant="BROWSER")
        self.context = {"credentialFile": "/unit/scoped/file"}
        self.refresh()
        result = self.execute()
        self.assertEqual("BROWSER", result["variant"])
        self.assertEqual({"readback": True, "denial": True}, result["assertions"])
        self.assertIn("oracle.json", result["artifacts"])
        self.assertNotIn("context.json", result["artifacts"])
        with self.assertRaises(FileExistsError):
            runner.run(self.env)  # Durable request makes an uncertain attempt non-replayable.

    def test_zero_exit_or_failed_process_never_creates_success(self):
        with patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaises(FileNotFoundError):
                runner.run(self.env)
        self.assertFalse((self.artifact / "native-result.json").exists())

    def test_process_failure_retains_request_and_does_not_retry(self):
        with patch.object(runner.subprocess, "run", side_effect=subprocess.CalledProcessError(1, [])) as process:
            with self.assertRaises(subprocess.CalledProcessError):
                runner.run(self.env)
            self.assertEqual(1, process.call_count)
        self.assertTrue((self.artifact / "adapter-request.json").exists())
        self.assertFalse((self.artifact / "native-result.json").exists())

    def test_wrong_environment_binding_is_refused_before_effects(self):
        for key in ("ID", "SURFACE", "VARIANT", "JOURNEY", "INVOCATION_ID", "GENERATION", "PHASE", "NATIVE_RESULT"):
            with self.subTest(key=key), patch.object(runner.subprocess, "run") as process:
                env = dict(self.env, **{"P0V3_CASE_" + key: "foreign"})
                with self.assertRaises(ValueError): runner.run(env)
                process.assert_not_called()
        self.env["P0V3_CASE_ADAPTER_SHA256"] = "f" * 64
        with self.assertRaises(ValueError): runner.run(self.env)

    def test_false_missing_extra_and_non_boolean_assertions_fail(self):
        changes = [lambda r: r.update(invocationId="foreign"), lambda r: r.update(schemaVersion=2),
                   lambda r: r.update(extra=True), lambda r: r.update(assertions={}),
                   lambda r: r["assertions"].update(readback=False), lambda r: r["assertions"].update(readback=1),
                   lambda r: r["assertions"].update(extra=True), lambda r: r.update(artifacts={}),
                   lambda r: r.update(oracle={}), lambda r: r.update(oracle=[])]
        for change in changes:
            with self.subTest(change=change):
                self.transform = change
                with patch.object(runner.subprocess, "run", side_effect=self.adapter_result):
                    with self.assertRaises(ValueError): runner.run(self.env)
                self.assertFalse((self.artifact / "native-result.json").exists())
                for name in ("adapter-request.json", "adapter-result.json", "protocol.json"):
                    (self.artifact / name).unlink(missing_ok=True)

    def test_restore_compares_original_install_oracle_without_recreation(self):
        self.execute()
        original = self.artifact
        self.artifact = self.root / "restored"
        self.artifact.mkdir(mode=0o700)
        self.context = {"sourceObservation": str(original / "native-result.json"),
                        "sourceInvocation": str(original / "intent.json")}
        self.invocation["binding"].update(phase="RESTORE", generationId="restored")
        self.invocation["invocationId"] = "restore-invocation"
        self.env.update(P0V3_CASE_ARTIFACT_DIR=str(self.artifact), P0V3_CASE_CONTEXT=str(self.artifact / "context.json"),
                        P0V3_CASE_NATIVE_RESULT=str(self.artifact / "native-result.json"))
        self.refresh()
        result = self.execute()
        self.assertEqual("RESTORE", result["phase"])
        self.assertEqual(runner.load(original / "oracle.json"), runner.load(self.artifact / "oracle.json"))
        for field in ("serviceId", "variant", "surface", "journey"):
            foreign = copy.deepcopy(self.invocation)
            foreign[field] = "foreign"
            with self.assertRaises(ValueError): runner.source_oracle(foreign, self.context)
        for field in ("trialId", "candidate", "phase", "generationId"):
            foreign = copy.deepcopy(self.invocation)
            foreign["binding"][field] = "install" if field == "generationId" else "foreign"
            with self.assertRaises(ValueError): runner.source_oracle(foreign, self.context)
        self.put(original / "oracle.json", {"changed": True})
        with self.assertRaises(ValueError): runner.source_oracle(self.invocation, self.context)

    def test_restore_divergent_oracle_and_install_source_context_fail(self):
        self.context = {"sourceObservation": "/foreign"}
        self.refresh()
        with self.assertRaises(ValueError): runner.run(self.env)
        self.context = {}; self.refresh()
        self.transform = lambda result: result.update(oracle={"divergent": True})
        with patch.object(runner, "source_oracle", return_value={"originalFixture": "unit-only"}), \
             patch.object(runner.subprocess, "run", side_effect=self.adapter_result):
            with self.assertRaises(ValueError): runner.run(self.env)

    def test_evidence_aliases_modes_traversal_and_reserved_names_fail(self):
        path = self.artifact / "data.json"
        expected = runner.save(path, {"unit": True})
        runner.artifacts(self.artifact, {"data.json": expected})
        for name in ("../data.json", "/data.json", "./data.json", "intent.json", ""):
            with self.assertRaises(ValueError): runner.artifacts(self.artifact, {name: expected})
        with self.assertRaises(ValueError): runner.artifacts(self.artifact, {"data.json": "a" * 64})
        path.chmod(0o644)
        with self.assertRaises(ValueError): runner.private(path)
        path.chmod(0o600)
        link = self.artifact / "link.json"
        os.link(path, link)
        with self.assertRaises(ValueError): runner.private(path)
        link.unlink(); link.symlink_to(path)
        with self.assertRaises(ValueError): runner.private(link)
        with self.assertRaises(ValueError): runner.private(path, maximum=1)
        with self.assertRaises(ValueError): runner.save(self.artifact / "huge", {"x": "x" * (4 * 1024 * 1024)})
        duplicate = self.artifact / "duplicate"
        duplicate.write_text('{"x":1,"x":2}'); duplicate.chmod(0o600)
        with self.assertRaises(ValueError): runner.load(duplicate)

    def test_android_api_signer_apk_and_package_are_pinned_to_catalog(self):
        catalog = json.loads((Path(__file__).parent.parent / "cases/android-apps.json").read_text())
        app = next(a for a in catalog["apps"] if "ntfy" in a["serviceIds"])
        self.invocation.update(surface="ANDROID", variant="API34")
        android = {"adb": str(self.adapter), "apksigner": str(self.adapter), "apk": str(self.adapter),
                   "serial": "emulator-5554", "packageName": app["packageName"]}
        self.context = {"android": android}
        def command(argv):
            if "verify" in argv: return "Signer #1 certificate SHA-256 digest: " + app["signerSha256"]
            return "34" if argv[-1] == "ro.build.version.sdk" else "1"
        with patch.object(runner, "file_digest", return_value=app["sha256"]), patch.object(runner, "command", side_effect=command):
            value = runner.android_provenance(self.invocation, self.context)
            self.assertEqual(34, value["api"])
            self.invocation["variant"] = "API36"
            with self.assertRaises(ValueError): runner.android_provenance(self.invocation, self.context)
            self.invocation["variant"] = "API34"
            android["serial"] = "physical-device"
            with self.assertRaises(ValueError): runner.android_provenance(self.invocation, self.context)
            android["serial"] = "emulator-5554"
            self.invocation["serviceId"] = "donetick"
            with self.assertRaises(ValueError): runner.android_provenance(self.invocation, self.context)
            self.invocation["serviceId"] = "ntfy"
        with patch.object(runner, "file_digest", return_value="f" * 64):
            with self.assertRaises(ValueError): runner.android_provenance(self.invocation, self.context)
        with patch.object(runner, "file_digest", return_value=app["sha256"]), patch.object(runner, "command", return_value="bad signer"):
            with self.assertRaises(ValueError): runner.android_provenance(self.invocation, self.context)
        self.refresh()
        with patch.object(runner, "android_provenance", return_value=value), \
             patch.object(runner, "installed_android", return_value={}):
            result = self.execute()
        self.assertIn("client-provenance.json", result["artifacts"])

    def test_installed_android_reads_actual_device_package_bytes(self):
        data = b"unit APK, not an Android client"
        provenance = {"serial": "emulator-5554", "packageName": "unit.client", "apkSha256": runner.digest(data)}
        context = {"android": {"adb": "/unit/adb"}}
        def command(argv, **kwargs):
            if "pull" in argv:
                Path(argv[-1]).write_bytes(data)
                return ""
            return "package:/data/app/unit-123/base.apk"
        with patch.object(runner, "command", side_effect=command):
            hashes = runner.installed_android(self.artifact, context, provenance)
            runner.artifacts(self.artifact, hashes, reserved=set())
            self.assertFalse((self.artifact / "tmp/installed-client.apk").exists())
        with patch.object(runner, "command", return_value="package:/data/app/split.apk\npackage:/data/app/base.apk"):
            with self.assertRaises(ValueError): runner.installed_android(self.artifact, context, provenance)
        (self.artifact / "installed-client.json").unlink()
        provenance["apkSha256"] = "f" * 64
        with patch.object(runner, "command", side_effect=command):
            with self.assertRaises(ValueError): runner.installed_android(self.artifact, context, provenance)

    def test_context_digest_and_adapter_changes_are_refused(self):
        self.invocation["contextSha256"] = "f" * 64
        self.refresh()
        with self.assertRaises(ValueError): runner.run(self.env)
        self.invocation["contextSha256"] = runner.file_digest(self.artifact / "context.json")
        self.refresh()
        self.transform = lambda result: self.adapter.write_text("changed fixture")
        with patch.object(runner.subprocess, "run", side_effect=self.adapter_result):
            with self.assertRaises(ValueError): runner.run(self.env)

    def test_command_is_bounded_and_nonzero_does_not_become_success(self):
        with patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "value\n", "")) as process:
            self.assertEqual("value", runner.command(["/unit/tool"]))
            self.assertEqual(30, process.call_args.kwargs["timeout"])
            self.assertTrue(process.call_args.kwargs["check"])
        with patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "x" * (1024 * 1024 + 1), "")):
            with self.assertRaises(ValueError): runner.command(["/unit/tool"])


if __name__ == "__main__":
    unittest.main()

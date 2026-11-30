import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("kopia_adapter", Path(__file__).resolve().parents[1] / "runners/kopia-native.py")
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


def snapshot_receipt():
    # KopiaSnapshotReceipt wire shape, not the smaller result oracle.
    return {'schemaVersion': 1, 'id': 'cap-0123456789ab', 'generation': 'q-123456789abc',
            'bundleSha256': 'c' * 64, 'snapshotId': 'a' * 32, 'rootObjectId': 'k' + 'b' * 40,
            'manifestSha256': 'd' * 64, 'files': 1, 'plaintextBytes': 123,
            'image': 'unit/kopia@sha256:' + '7' * 64, 'imageId': '8' * 64}


def snapshot_oracle(receipt):
    return {key: receipt[key] for key in ('snapshotId', 'rootObjectId', 'generation', 'bundleSha256', 'manifestSha256')}


class KopiaAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        def file(name, content):
            path = self.root / name
            path.write_bytes(content)
            path.chmod(0o600)
            return str(path)
        self.root.chmod(0o700)  # Scratch may inherit a setgid bit.
        self.receipt = snapshot_receipt()
        receipt = json.dumps(self.receipt, separators=(',', ':')).encode()
        self.request = {"schemaVersion": 1, "invocation": {"invocationId": "unit", "serviceId": "kopia", "surface": "HEADLESS", "variant": "NATIVE",
            "requiredAssertions": sorted(adapter.ASSERTIONS), "binding": {"phase": "INSTALL"}},
            "context": {"kopiaBinary": file("kopia", b"synthetic executable pin, never run"),
                        "kopiaSha256": hashlib.sha256(b"synthetic executable pin, never run").hexdigest(),
                        "repository": str(self.root), "custodyFile": file("custody", b"KOPIA_PASSWORD=" + b"a" * 64 + b"\n"),
                        "receiptFile": file("receipt", receipt), "receiptSha256": hashlib.sha256(receipt).hexdigest()},
            "artifactDirectory": str(self.root), "sourceOracle": None}
        self.snapshot = {"id": "a" * 32, "rootEntry": {"obj": "k" + "b" * 40},
                         "source": {"host": self.receipt["generation"], "path": "/source", "userName": "p0v3"}}
        self.calls = []
        self.denial = b"invalid repository password"
        self.denial_exit = 1
        self.verify_exit = 0

    def execute(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        self.assertIn("--no-persist-credentials", argv)
        self.assertNotIn("KOPIA_PASSWORD", " ".join(argv))
        self.assertEqual(300, kwargs["timeout"])
        output, error, code = b"", b"", 0
        env = kwargs['env']
        args = argv[3:]
        connect = ['repository', 'connect', 'filesystem', '--path=' + str(self.root), '--readonly', '--no-check-for-updates']
        if Path(env['KOPIA_CONFIG_PATH']).name == 'wrong.config':
            self.assertEqual(connect, args)
            self.assertNotEqual('a' * 64, env['KOPIA_PASSWORD'])
            self.assertEqual('wrong.config.cache', Path(env['KOPIA_CACHE_DIRECTORY']).name)
            code, error = self.denial_exit, self.denial
        else:
            self.assertEqual('a' * 64, env['KOPIA_PASSWORD'])
            if args == ['repository', 'status']:
                output = b'Encryption: AES256-GCM-HMAC-SHA256\n'
            elif args == ['snapshot', 'list', '--all', '--json', '--show-identical']:
                output = json.dumps([self.snapshot]).encode()
            elif args == ['snapshot', 'verify', '--verify-files-percent=100']:
                code = self.verify_exit
            else:
                self.assertEqual(connect, args)
        return subprocess.CompletedProcess(argv, code, output, error)

    def test_native_proof_retains_original_snapshot_and_requires_cryptographic_wrong_key_denial(self):
        result = adapter.probe(self.request, self.execute)
        self.assertEqual(snapshot_oracle(self.receipt), result['oracle'])
        self.assertEqual(dict.fromkeys(adapter.ASSERTIONS, True), result["assertions"])
        self.assertEqual(5, len(self.calls))
        self.assertTrue(all("--readonly" in argv for argv, _ in self.calls if "connect" in argv))
        evidence = (self.root / "kopia-verification.json").read_bytes()
        self.assertNotIn(b"KOPIA_PASSWORD", evidence)
        self.assertEqual(hashlib.sha256(evidence).hexdigest(), result["artifacts"]["kopia-verification.json"])

    def test_restore_is_read_only_and_cannot_adopt_a_different_original(self):
        self.request["invocation"]["binding"]["phase"] = "RESTORE"
        self.request["invocation"]["requiredAssertions"] = sorted(adapter.ASSERTIONS | adapter.RESTORE_ASSERTIONS)
        self.request['invocation']['binding']['generationId'] = 'q-abcdef123456'
        self.request['context']['restore'] = {'controllerDirectory': str(self.root / 'unavailable-controller')}
        oracle = snapshot_oracle(self.receipt)
        self.request['sourceOracle'] = dict(oracle, snapshotId='e' * 32)
        with self.assertRaisesRegex(ValueError, 'original'):
            adapter.probe(self.request, self.execute)
        self.assertFalse((self.root / 'kopia-verification.json').exists())
        self.calls.clear()
        self.request['sourceOracle'] = oracle
        # Matching readback alone cannot mint an isolation/no-replay result.
        with self.assertRaisesRegex(FileNotFoundError, 'unavailable-controller'):
            adapter.probe(self.request, self.execute)
        self.assertEqual(snapshot_oracle(self.receipt), self.request['sourceOracle'])
        self.assertEqual(5, len(self.calls))
        self.assertFalse((self.root / 'kopia-verification.json').exists())
        self.assertFalse(any('create' in argv or 'delete' in argv or 'pin' in argv for argv, _ in self.calls))

    def test_generic_nonzero_wrong_key_status_is_not_authentication_evidence(self):
        self.denial = b"repository not found"
        with self.assertRaisesRegex(ValueError, "cryptographic denial"):
            adapter.probe(self.request, self.execute)
        self.denial, self.denial_exit = b"invalid repository password", 0
        with self.assertRaises(ValueError):
            adapter.probe(self.request, self.execute)

    def test_pins_snapshot_lineage_and_full_verification_fail_closed(self):
        self.request["context"]["kopiaSha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            adapter.probe(self.request, self.execute)
        self.assertEqual([], self.calls)
        self.request["context"]["kopiaSha256"] = hashlib.sha256(Path(self.request["context"]["kopiaBinary"]).read_bytes()).hexdigest()
        self.snapshot["rootEntry"]["obj"] = "k" + "e" * 40
        with self.assertRaisesRegex(ValueError, "lineage"):
            adapter.probe(self.request, self.execute)
        self.snapshot["rootEntry"]["obj"] = self.receipt["rootObjectId"]
        self.verify_exit = 1
        with self.assertRaisesRegex(ValueError, "no retry"):
            adapter.probe(self.request, self.execute)
        self.assertFalse((self.root / "kopia-verification.json").exists())

    def test_process_wrapper_owns_group_and_kills_only_it_on_timeout(self):
        with patch.object(adapter.subprocess, "Popen") as launch, patch.object(adapter.os, "killpg") as kill:
            process = launch.return_value
            process.pid = 123456
            process.communicate.side_effect = [subprocess.TimeoutExpired(["synthetic"], 1), (b"", b"")]
            with self.assertRaises(subprocess.TimeoutExpired):
                adapter.bounded_run(["synthetic"], timeout=1, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            launch.assert_called_once()
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            kill.assert_called_once_with(123456, adapter.signal.SIGKILL)
        with patch.object(adapter.subprocess, "Popen") as launch:
            launch.return_value.communicate.return_value = (b"result", b"")
            launch.return_value.returncode = 0
            self.assertEqual(b"result", adapter.bounded_run(["synthetic"], input=b"private", timeout=1, check=False).stdout)
            self.assertEqual(subprocess.PIPE, launch.call_args.kwargs["stdin"])

    def test_timeout_propagates_without_retry_or_evidence(self):
        calls = []
        def timeout(argv, **kwargs):
            calls.append(argv)
            raise subprocess.TimeoutExpired(argv, 300)
        with self.assertRaises(subprocess.TimeoutExpired):
            adapter.probe(self.request, timeout)
        self.assertEqual(1, len(calls))
        self.assertFalse((self.root / "kopia-verification.json").exists())

    def test_restore_admission_observes_isolation_and_refuses_initializer_replay(self):
        def directory(path):
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(0o700)
            return path
        def write(path, value):
            path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
            path.chmod(0o600)
        # Inert pin-closure inputs; the audit is only a double at the execute seam.
        controller = directory(self.root / "controller")
        binary = directory(controller / "bin") / "p0-v3-platform"
        library = directory(controller / "lib") / "p0-v3-platform.jar"
        write(binary, b"unit pinned controller")
        write(library, b"unit pinned library")
        for path in (controller, controller / "bin", controller / "lib", binary):
            path.chmod(0o755)
        library.chmod(0o644)
        descriptor = {"bin/p0-v3-platform": {"mode": 0o755, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()},
                      "lib/p0-v3-platform.jar": {"mode": 0o644, "sha256": hashlib.sha256(library.read_bytes()).hexdigest()}}
        write(controller / "controller.json", descriptor)
        (controller / "controller.json").chmod(0o644)
        base, runtime = directory(self.root / "generations"), directory(self.root / "runtime")
        target_id = "q-abcdef123456"
        source_name, target_name = self.receipt["generation"] + "-core", target_id + "-core"
        source = {"members": [{"member": {"name": source_name}, "runtimeFingerprint": "f" * 64,
                   "spec": {"processes": [{"id": "daemon"}, {"id": "init", "oneShot": True}]}}]}
        source_root = directory(base / self.receipt["generation"])
        write(source_root / "bundle.json", source)
        self.receipt['bundleSha256'] = hashlib.sha256((source_root / 'bundle.json').read_bytes()).hexdigest()
        receipt = json.dumps(self.receipt, separators=(',', ':')).encode()
        write(Path(self.request['context']['receiptFile']), receipt)
        self.request['context']['receiptSha256'] = hashlib.sha256(receipt).hexdigest()
        target = {"recoverySourceKopia": self.receipt, "members": [{"member": {"name": target_name}, "runtimeFingerprint": "e" * 64,
                   "spec": {"processes": [{"id": "daemon"}]}}]}
        target_root = directory(base / target_id)
        write(target_root / "bundle.json", target)
        target_hash = hashlib.sha256((target_root / "bundle.json").read_bytes()).hexdigest()
        write(target_root / "stage.result.json", {"action": "restore-import", "passed": True, "bundleSha256": target_hash})
        member_root = directory(runtime / target_name)
        marker = ("p0v3-native-volume-import-v1\n" + "e" * 64 + "\n" + self.request["context"]["receiptSha256"] + "\n").encode()
        for suffix in ("intent", "complete"):
            write(member_root / ("runtime.import." + suffix), marker)
        self.request['invocation']['binding'].update(phase='RESTORE', generationId=target_id)
        self.request['sourceOracle'] = snapshot_oracle(self.receipt)
        self.request["context"]["restore"] = {"controllerDirectory": str(controller),
            "controllerSha256": hashlib.sha256((controller / "controller.json").read_bytes()).hexdigest(), "generationBase": str(base),
            "runtimeBase": str(runtime), "targetBundleSha256": target_hash}
        source = [{'id': 'daemon', 'state': 'exited', 'exitCode': 0},
                  {'id': 'init', 'state': 'completed', 'exitCode': 0}]
        restored = [{'id': 'daemon', 'state': 'running', 'exitCode': None}]
        calls = []

        def audit(argv, **kwargs):
            self.assertEqual([str(binary), 'release', 'generation-audit'], argv[:-2])
            calls.append(argv[-2])
            original = argv[-2] == self.receipt['generation']
            if not original:
                self.assertEqual(target_id, argv[-2])
            digest = self.receipt['bundleSha256'] if original else self.request['context']['restore']['targetBundleSha256']
            self.assertEqual(digest, argv[-1])
            value = {'id': argv[-2], 'bundleSha256': digest, 'members': [{
                'name': source_name if original else target_name, 'fingerprint': ('f' if original else 'e') * 64,
                'maintenanceId': 'restore-fence' if original else None, 'statuses': source if original else restored}]}
            return subprocess.CompletedProcess(argv, 0, json.dumps(value).encode(), b'')

        def admit():
            return adapter.restore_admission(self.request, self.receipt, audit, controller_owner=os.getuid())

        self.assertEqual(2, len(admit()))
        self.assertEqual([self.receipt['generation'], target_id], calls)
        calls.clear()
        completion = member_root / 'runtime.import.complete'
        write(completion, marker.replace(self.request['context']['receiptSha256'].encode(), b'0' * 64))
        with self.assertRaisesRegex(ValueError, 'imported lineage changed'):
            admit()
        self.assertEqual([], calls)
        write(completion, marker)
        source[0]['state'] = 'running'
        with self.assertRaisesRegex(ValueError, 'isolation'):
            admit()
        self.assertEqual([self.receipt['generation']], calls)
        source[0]['state'] = 'exited'
        target["members"][0]["spec"]["processes"].append({"id": "init", "oneShot": True})
        write(target_root / "bundle.json", target)
        new_hash = hashlib.sha256((target_root / "bundle.json").read_bytes()).hexdigest()
        self.request["context"]["restore"]["targetBundleSha256"] = new_hash
        write(target_root / "stage.result.json", {"action": "restore-import", "passed": True, "bundleSha256": new_hash})
        with self.assertRaisesRegex(ValueError, 'live process cohort differs'):
            admit()
        # A matching audit with a running one-shot is the real no-replay regression;
        # testing a mismatched process roster alone cannot detect it.
        restored.append({'id': 'init', 'state': 'running', 'exitCode': None})
        with self.assertRaisesRegex(ValueError, 'initializer'):
            admit()
        # Removing only the oneShot label cannot turn the source initializer into a target daemon.
        target['members'][0]['spec']['processes'][-1]['oneShot'] = False
        write(target_root / 'bundle.json', target)
        new_hash = hashlib.sha256((target_root / 'bundle.json').read_bytes()).hexdigest()
        self.request['context']['restore']['targetBundleSha256'] = new_hash
        write(target_root / 'stage.result.json', {'action': 'restore-import', 'passed': True, 'bundleSha256': new_hash})
        with self.assertRaisesRegex(ValueError, 'initializer'):
            admit()

    def test_private_inputs_and_exact_assertion_set(self):
        self.request["invocation"]["requiredAssertions"].append("fabricated")
        with self.assertRaises(ValueError):
            adapter.probe(self.request, self.execute)
        self.request["invocation"]["requiredAssertions"].remove("fabricated")
        Path(self.request["context"]["custodyFile"]).chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private input"):
            adapter.probe(self.request, self.execute)
        self.assertEqual([], self.calls)


browser_spec = importlib.util.spec_from_file_location("kopia_browser_adapter", Path(__file__).resolve().parents[1] / "runners/kopia-browser.py")
browser_adapter = importlib.util.module_from_spec(browser_spec)
browser_spec.loader.exec_module(browser_adapter)


class KopiaBrowserSurfaceTests(unittest.TestCase):
    def test_historical_origin_is_not_a_selected_serving_route(self):
        root = Path(__file__).resolve().parents[2]
        manifest = json.loads((root / 'qualification/cases/manifest.json').read_bytes())
        case, = [r for r in manifest['cases'] if (r['serviceId'], r['variant']) == ('kopia', 'BROWSER')]
        self.assertEqual(browser_adapter.CASE_ORIGIN + '/', case['url'])
        self.assertFalse(any(r['serviceId'] == 'kopia' for r in manifest['applianceCases']))

        fragments = root / 'graph/resources/fragments'
        ref, = [r for r in json.loads((root / 'release/p0-canonical-full.json').read_bytes())['fragments']
                if r.split('/')[1] == 'kopia']
        task = json.loads((fragments / ref / 'task.json').read_bytes())
        self.assertEqual(('manual', 'none'), (task['lifecycle'], task['network']))
        policy = json.loads((fragments / 'v3/canonical/r10/manifest.yaml').read_bytes())
        module, = [m for m in policy['integratedReference']['modules'] if m['id'] == 'kopia']
        route, = module['privateRoutes']
        self.assertEqual(('kopia.datamancy.net', 'FOLDED', None),
                         (route['host'], route['policy'], route.get('process')))


class KopiaBrowserAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        def file(name, data):
            path = self.root / name
            path.write_bytes(data)
            path.chmod(0o600)
            return str(path), hashlib.sha256(data).hexdigest()
        self.root.chmod(0o700)
        receipt = snapshot_receipt()
        receipt_file, receipt_hash = file('receipt.json', json.dumps(receipt, separators=(',', ':')).encode())
        java, java_hash = file("java", b"synthetic java, never executed")
        chrome, chrome_hash = file("chrome", b"synthetic chrome, never executed")
        jar, jar_hash = file("playwright.jar", b"synthetic jar pin")
        credentials, _ = file("ui-credentials.json", b'{"username":"operator","password":"synthetic-only-password"}')
        self.request = {"schemaVersion": 1, "invocation": {"invocationId": "browser-unit", "serviceId": "kopia", "surface": "WEB", "variant": "BROWSER",
            "binding": {"phase": "INSTALL", "generationId": receipt['generation']}, "requiredAssertions": ["browser-workflow", "browser-authorization-denial"]},
            "url": "https://backup.datamancy.net", "context": {"approvedHost": "backup.datamancy.net", "receiptFile": receipt_file,
            "receiptSha256": receipt_hash, "browser": {"java": java, "javaSha256": java_hash, "chromium": chrome,
            "chromiumSha256": chrome_hash, "classpath": {jar: jar_hash}, "credentialsFile": credentials, "spkiSha256Base64": "A" * 43 + "="}},
            "artifactDirectory": str(self.root), "sourceOracle": None}
        self.receipt = receipt
        self.calls = []
        self.bad_digest = False
        self.anonymous_denied = True

    def execute(self, argv, **kwargs):
        self.calls.append(argv)
        config = json.loads(kwargs["input"])
        self.assertNotIn("synthetic-only-password", " ".join(argv))
        self.assertEqual("1", kwargs["env"]["PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD"])
        source = Path(argv[-1]).read_text()
        self.assertIn("page.waitForDownload", source)
        self.assertIn('manifest.waitFor', source)
        self.assertIn('r.status()==401||r.status()==403', source)
        self.assertIn('r.request().method().equals("GET")', source)
        self.assertNotIn('setIgnoreHTTPSErrors', source)
        self.assertEqual(self.request['url'].rstrip('/'), config['origin'])
        self.assertEqual(snapshot_oracle(self.receipt)['manifestSha256'], config['manifestSha256'])
        Path(config['screenshot']).write_bytes(b'\x89PNG\r\n\x1a\nsynthetic test-owned image')
        observed = {'rootObjectId': self.receipt['rootObjectId'],
                    'manifestSha256': '0' * 64 if self.bad_digest else self.receipt['manifestSha256'],
                    'anonymousDenied': self.anonymous_denied}
        return subprocess.CompletedProcess(argv, 0, json.dumps(observed).encode(), b"")

    def test_context_cannot_retarget_the_historical_browser_case(self):
        # Both fields agree, but this is not the case's manifest authority.
        self.request['url'] = 'https://other.datamancy.net/'
        self.request['context']['approvedHost'] = 'other.datamancy.net'
        with self.assertRaisesRegex(ValueError, 'approved HTTPS'):
            browser_adapter.probe(self.request, self.execute)
        self.assertEqual([], self.calls)

    def test_install_cannot_adopt_another_generations_receipt(self):
        self.request['invocation']['binding']['generationId'] = 'q-abcdef123456'
        with self.assertRaisesRegex(ValueError, 'generation'):
            browser_adapter.probe(self.request, self.execute)
        self.assertEqual([], self.calls)

    def test_numeric_denial_is_not_a_browser_observation(self):
        self.anonymous_denied = 1  # Python equality alone equates this with True.
        with self.assertRaisesRegex(ValueError, 'exact manifest and denial'):
            browser_adapter.probe(self.request, self.execute)
        self.assertFalse((self.root / 'kopia-browser.json').exists())
        self.assertFalse((self.root / 'kopia-browser.png').exists())

    def test_browser_download_and_unauthorized_context_bind_original_manifest(self):
        self.request['url'] += '/'  # Exact manifest spelling, normalized for relative UI routes.
        result = browser_adapter.probe(self.request, self.execute)
        self.assertEqual(snapshot_oracle(self.receipt), result['oracle'])
        self.assertEqual(1, len(self.calls))
        for name, digest in result["artifacts"].items():
            self.assertEqual(digest, hashlib.sha256((self.root / name).read_bytes()).hexdigest())
            self.assertEqual(0o600, (self.root / name).stat().st_mode & 0o777)

    def test_unknown_browser_semantics_and_foreign_origins_fail_closed(self):
        self.bad_digest = True
        with self.assertRaisesRegex(ValueError, "exact manifest"):
            browser_adapter.probe(self.request, self.execute)
        self.assertFalse((self.root / "kopia-browser.json").exists())
        self.bad_digest = False
        self.anonymous_denied = False
        with self.assertRaisesRegex(ValueError, 'exact manifest and denial'):
            browser_adapter.probe(self.request, self.execute)
        self.assertFalse((self.root / 'kopia-browser.json').exists())
        self.assertFalse((self.root / 'kopia-browser.png').exists())
        self.request['url'] = 'https://evil.invalid'
        with self.assertRaisesRegex(ValueError, 'approved HTTPS'):
            browser_adapter.probe(self.request, self.execute)
        self.assertEqual(2, len(self.calls))

    def test_restore_browser_requires_original_oracle_and_separate_live_import_admission(self):
        self.request["invocation"]["binding"]["phase"] = "RESTORE"
        self.request["invocation"]["requiredAssertions"] += sorted(adapter.RESTORE_ASSERTIONS)
        self.request['invocation']['binding']['generationId'] = 'q-abcdef123456'
        self.request['context']['restore'] = {'controllerDirectory': str(self.root / 'unavailable-controller')}
        oracle = snapshot_oracle(self.receipt)
        self.request['sourceOracle'] = dict(oracle, snapshotId='e' * 32)
        with self.assertRaisesRegex(ValueError, 'oracle'):
            browser_adapter.probe(self.request, self.execute)
        self.assertEqual([], self.calls)
        self.request['sourceOracle'] = oracle
        with self.assertRaisesRegex(FileNotFoundError, 'unavailable-controller'):
            browser_adapter.probe(self.request, self.execute)
        self.assertEqual(1, len(self.calls))
        self.assertEqual(snapshot_oracle(self.receipt), self.request['sourceOracle'])
        self.assertFalse((self.root / 'kopia-browser.json').exists())
        self.assertFalse((self.root / 'kopia-browser.png').exists())

    def test_browser_pin_failure_precedes_execution(self):
        self.request["context"]["browser"]["javaSha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            browser_adapter.probe(self.request, self.execute)
        self.assertEqual([], self.calls)


if __name__ == "__main__":
    unittest.main()

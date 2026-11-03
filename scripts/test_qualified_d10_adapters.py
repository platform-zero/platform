import copy
import importlib.util
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("qualified_caddy", Path(__file__).resolve().parents[1] / "runners/caddy-native.py")
caddy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(caddy)


class QualifiedCaddyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.token = self.root / "token"
        self.token.write_text("a" * 64)
        self.token.chmod(0o600)
        self.host = "web.datamancy.net"
        self.container = "p0v3-live-q-111111111111-caddy-caddy"
        self.body = b"original synthetic route fixture"
        self.old = {"sha256": "1" * 64, "serial": "1", "expires": 1000}
        self.new = {"sha256": "2" * 64, "serial": "2", "expires": 2000}
        self.request = {"schemaVersion": 1, "invocation": {"invocationId": "unit-invocation", "serviceId": "caddy",
            "surface": "HEADLESS", "variant": "NATIVE", "binding": {"phase": "INSTALL", "generationId": "q-111111111111"},
            "requiredAssertions": sorted(caddy.BASE)}, "context": {
                "hosts": {self.host: {"nonce": "n" * 40, "path": "/synthetic", "bodySha256": caddy.digest(self.body)}},
                "address": "10.0.0.2", "foreignHost": "unapproved.datamancy.net", "acceptanceTokenFile": str(self.token),
                "renewalWaitSeconds": 2}, "sourceOracle": None, "artifactDirectory": str(self.root)}
        self.spec = {"processes": [{"id": "caddy", "command": ["run"]}]}
        self.observed = {"NetworkSettings": {"Networks": {"target-network": {}}},
                         "Mounts": [{"Type": "volume", "Name": "target-state"}]}
        self.calls = []
        self.authorized = 0
        self.renew = True
        self.bad_http = False
        self.deny = True
        self.foreign_deny = True
        self.clock = 0.0

    def tearDown(self):
        self.temporary.cleanup()

    def pause(self, seconds):
        self.clock += seconds

    def transport(self, host, address, port, path, token=None, tls_context=None):
        self.calls.append((host, address, port, path, token is not None))
        if host == self.request["context"]["foreignHost"]:
            if self.foreign_deny:
                raise ssl.SSLError("synthetic denied SNI")
            return 200, b"foreign", self.old
        if port == 80:
            return (302 if self.bad_http else 200), ("p0v3-http01-" + "n" * 40).encode(), None
        self.assertIsNotNone(tls_context)
        if token is None:
            return (503 if self.deny else 200), b"", self.old
        self.assertEqual("a" * 64, token)
        self.authorized += 1
        return 200, self.body, self.new if self.renew and self.authorized > 1 else self.old

    def probe(self):
        runtime = (self.container, self.spec, self.observed, self.spec["processes"][0])
        with patch.object(caddy, "runtime", return_value=runtime), patch.object(caddy, "request_http", side_effect=self.transport):
            return caddy.probe(self.request, lambda: self.clock, self.pause)

    def test_install_records_observed_renewal_not_an_unchanged_valid_certificate(self):
        assertions, oracle, evidence = self.probe()
        self.assertEqual({name: True for name in caddy.BASE}, assertions)
        self.assertEqual(self.new, evidence["renewed"][self.host])
        self.assertEqual(self.new["sha256"], oracle["hosts"][self.host]["certificateSha256"])
        self.assertIn((self.host, self.host, 80, "/.well-known/acme-challenge/" + "n" * 40, False), self.calls)
        self.renew = False
        self.authorized = 0
        with self.assertRaisesRegex(ValueError, "renewal not observed"):
            self.probe()

    def test_http01_authorization_and_foreign_host_failures_do_not_become_success(self):
        for flag, error in (("bad_http", "HTTP-01"), ("deny", "unauthorized"), ("foreign_deny", "foreign SNI")):
            with self.subTest(flag=flag):
                old = getattr(self, flag)
                setattr(self, flag, not old)
                self.authorized = 0
                with self.assertRaisesRegex(ValueError, error):
                    self.probe()
                setattr(self, flag, old)

    def test_replacement_with_older_expiry_is_not_renewal(self):
        self.new["expires"] = 999
        with self.assertRaisesRegex(ValueError, "not a renewed"):
            self.probe()

    def restore(self):
        self.request["invocation"]["binding"]["phase"] = "RESTORE"
        self.request["invocation"]["requiredAssertions"] = sorted(caddy.BASE | caddy.RESTORE)
        self.request["sourceOracle"] = {"container": "p0v3-live-q-222222222222-caddy-caddy", "hosts": {
            self.host: {"bodySha256": caddy.digest(self.body), "certificateSha256": self.old["sha256"]}}}
        return {"NetworkSettings": {"Networks": {"source-network": {}}}, "Mounts": [{"Type": "volume", "Name": "source-state"}]}

    def test_restore_reads_original_cert_and_fixture_and_retains_independent_oracle(self):
        source = self.restore()
        with patch.object(caddy, "inspect", return_value=source):
            assertions, oracle, _ = self.probe()
        self.assertEqual(self.request["sourceOracle"], oracle)
        self.assertTrue(all(assertions.values()))
        self.assertIn((self.host, "10.0.0.2", 80, "/.well-known/acme-challenge/" + "n" * 40, False), self.calls)

    def test_restore_refuses_shared_network_state_bootstrap_and_changed_original(self):
        source = self.restore()
        for mutation in ("network", "volume", "resume", "initializer", "certificate"):
            with self.subTest(mutation=mutation):
                current = copy.deepcopy(source)
                spec = copy.deepcopy(self.spec)
                oracle = copy.deepcopy(self.request["sourceOracle"])
                if mutation == "network":
                    current["NetworkSettings"] = self.observed["NetworkSettings"]
                elif mutation == "volume":
                    current["Mounts"] = self.observed["Mounts"]
                elif mutation == "resume":
                    self.spec["processes"][0]["command"].append("--resume")
                elif mutation == "initializer":
                    self.spec["processes"].append({"oneShot": True})
                else:
                    self.request["sourceOracle"]["hosts"][self.host]["certificateSha256"] = "f" * 64
                self.authorized = 0
                with patch.object(caddy, "inspect", return_value=current), self.assertRaises(ValueError):
                    self.probe()
                self.spec, self.request["sourceOracle"] = spec, oracle

    def test_invalid_invocation_and_credential_fail_before_network(self):
        self.request["invocation"]["requiredAssertions"] = ["trusted-https"]
        with self.assertRaises(ValueError):
            self.probe()
        self.request["invocation"]["requiredAssertions"] = sorted(caddy.BASE)
        self.token.write_text("short")
        with self.assertRaises(ValueError):
            self.probe()
        self.assertFalse(self.calls)

    def test_private_input_and_immutable_artifacts(self):
        target = self.root / "artifact.json"
        sha = caddy.write_new(target, {"synthetic": True})
        self.assertEqual(sha, caddy.digest(caddy.private_read(target)))
        with self.assertRaises(FileExistsError):
            caddy.write_new(target, {"synthetic": False})
        link = self.root / "link"
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            caddy.private_read(link)
        target.chmod(0o644)
        with self.assertRaises(ValueError):
            caddy.private_read(target)

    def test_runtime_fingerprint_actual_image_mounts_and_network_address_are_checked(self):
        name = "q-111111111111-caddy"
        spec = {"name": name, "store": "CANONICAL_V2", "processes": [{"id": "caddy", "entrypoint": "/usr/bin/caddy", "command": ["run"],
            "imageId": "a" * 64, "environmentFile": "caddy.env", "files": [{"file": "caddy.json"}]}]}
        raw = json.dumps(spec, separators=(",", ":"))
        path = self.root / (name + ".json")
        path.write_text(raw)
        path.chmod(0o600)
        inputs = self.root / name
        inputs.mkdir(mode=0o700)
        for file in ("caddy.env", "caddy.json"):
            (inputs / file).write_text("synthetic " + file)
            (inputs / file).chmod(0o600)
        hashes = [file + ":" + caddy.digest((inputs / file).read_bytes()) for file in ("caddy.env", "caddy.json")]
        fingerprint = caddy.digest((raw + "\n" + "\n".join(hashes)).encode())
        observed = {"Config": {"Labels": {"io.p0v3.private-deployment": name, "io.p0v3.runtime-fingerprint": fingerprint}},
            "State": {"Running": True}, "Image": "sha256:" + "a" * 64, "Args": ["run"], "Path": "/usr/bin/caddy",
            "NetworkSettings": {"Networks": {"owned": {"IPAddress": "10.0.0.2"}}},
            "Mounts": [{"Type": "volume", "Name": "p0v3-live-" + name + "-volume-" + dest,
                        "Destination": "/" + dest} for dest in ("data", "config")]}
        context = {"runtimeSpec": str(path), "address": "10.0.0.2"}
        with patch.object(caddy, "inspect", return_value=observed):
            self.assertEqual(self.container, caddy.runtime(context, "q-111111111111")[0])
            observed["State"]["Running"] = False
            with self.assertRaises(ValueError):
                caddy.runtime(context, "q-111111111111")


if __name__ == "__main__":
    unittest.main()

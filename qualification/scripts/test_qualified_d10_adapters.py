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
        self.name = "q-111111111111-caddy"
        self.spec = {"name": self.name, "store": "CANONICAL_V2", "processes": [{
            "id": "caddy", "entrypoint": "/usr/bin/caddy", "command": ["run"], "imageId": "a" * 64,
            "networks": ["target-network"], "networkAliases": [{"network": "target-network", "host": self.host}]}]}
        self.observed = {"NetworkSettings": {"Networks": {"target-network": {"IPAddress": "10.0.0.2"}}},
                         "Mounts": [{"Type": "volume", "Name": f"p0v3-live-{self.name}-volume-{dest}",
                                     "Destination": "/" + dest} for dest in ("data", "config")]}
        self.source = None
        self.inspections = []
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
        if self.request["invocation"]["binding"]["phase"] == "RESTORE":
            self.assertEqual((self.host, self.request["context"]["address"], 443, "/synthetic", None),
                             (host, address, port, path, token))
            return 200, self.body, self.old
        if token is None:
            return (503 if self.deny else 200), b"", self.old
        self.assertEqual("a" * 64, token)
        self.authorized += 1
        return 200, self.body, self.new if self.renew and self.authorized > 1 else self.old

    def probe(self):
        spec_path = self.root / 'runtime.json'
        raw = json.dumps(self.spec, separators=(',', ':'))
        spec_path.write_text(raw)
        spec_path.chmod(0o600)
        self.request['context']['runtimeSpec'] = str(spec_path)
        daemon = self.spec['processes'][0]
        live = dict(self.observed, Config={'Labels': {'io.p0v3.private-deployment': self.name,
                    'io.p0v3.runtime-fingerprint': caddy.digest((raw + '\n').encode())}},
                    State={'Running': True}, Image='sha256:' + daemon['imageId'],
                    Args=daemon['command'], Path=daemon['entrypoint'])
        cohort = {self.container: live}
        if self.source is not None:
            cohort[self.source_container] = self.source

        def inspect(container):
            self.inspections.append(container)
            return cohort[container]

        with patch.object(caddy, 'inspect', side_effect=inspect), patch.object(caddy, 'request_http', side_effect=self.transport):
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
        context = self.request['context']
        del context['acceptanceTokenFile'], context['renewalWaitSeconds']
        context['bridge'] = {'originalHosts': [self.host], 'address': context['address'],
                             'clientNetwork': 'target-network', 'sourceStoppedProofSha256': '3' * 64,
                             'targetPrivateReadinessSha256': '4' * 64}
        self.source_container = 'p0v3-live-q-222222222222-caddy-caddy'
        self.request['sourceOracle'] = {'container': self.source_container, 'networks': ['source-network'],
            'volumes': ['source-data', 'source-config'], 'hosts': {
                self.host: {'bodySha256': caddy.digest(self.body), 'certificateSha256': self.old['sha256']}}}
        self.source = {'State': {'Running': False}, 'NetworkSettings': {'Networks': {'source-network': {}}},
                       'Mounts': [{'Type': 'volume', 'Name': name} for name in ('source-data', 'source-config')]}

    def test_restore_reads_original_cert_and_fixture_and_retains_independent_oracle(self):
        self.restore()
        original = copy.deepcopy(self.request['sourceOracle'])
        assertions, oracle, evidence = self.probe()
        self.assertEqual(original, oracle)
        self.assertEqual(original, self.request['sourceOracle'])
        self.assertEqual(dict.fromkeys(caddy.BASE | caddy.RESTORE, True), assertions)
        self.assertEqual([self.container, self.source_container], self.inspections)
        self.assertEqual([(self.host, '10.0.0.2', 443, '/synthetic', False),
                          ('unapproved.datamancy.net', '10.0.0.2', 443, '/', False)], self.calls)
        self.assertEqual({'phase': 'RESTORE', 'renewed': {}, 'restoredOriginal': {self.host: self.old}},
                         {key: evidence[key] for key in ('phase', 'renewed', 'restoredOriginal')})
        self.assertEqual(0, self.clock)

    def test_restore_refuses_shared_network_state_bootstrap_and_changed_original(self):
        self.restore()
        for mutation, error in (
            ('network', 'original network'), ('volume', 'share state'), ('running', 'still running'),
            ('publication', 'share publication'), ('alias', 'bridge binding'), ('resume', 'may replay'),
            ('initializer', 'may replay'), ('certificate', 'original certificate or fixture differs'),
            ('body', 'original certificate or fixture differs'), ('foreign', 'foreign SNI'),
        ):
            with self.subTest(mutation=mutation):
                saved = copy.deepcopy((self.spec, self.source, self.request['sourceOracle']))
                if mutation == 'network':
                    self.request['sourceOracle']['networks'].append('target-network')
                elif mutation == 'volume':
                    name = self.observed['Mounts'][0]['Name']
                    self.source['Mounts'][0]['Name'] = name
                    self.request['sourceOracle']['volumes'][0] = name
                elif mutation == 'running':
                    self.source['State']['Running'] = True
                elif mutation == 'publication':
                    self.spec['ingress'] = {'published': True}
                elif mutation == 'alias':
                    self.spec['processes'][0]['networkAliases'] = []
                elif mutation == 'resume':
                    self.spec['processes'][0]['command'].append('--resume')
                elif mutation == 'initializer':
                    self.spec['processes'].append({'id': 'init', 'oneShot': True})
                elif mutation == 'certificate':
                    self.request['sourceOracle']['hosts'][self.host]['certificateSha256'] = 'f' * 64
                elif mutation == 'body':
                    self.request['sourceOracle']['hosts'][self.host]['bodySha256'] = 'f' * 64
                else:
                    self.foreign_deny = False
                self.calls.clear()
                with self.assertRaisesRegex(ValueError, error):
                    self.probe()
                self.assertEqual({'certificate': 1, 'body': 1, 'foreign': 2}.get(mutation, 0), len(self.calls))
                self.spec, self.source, self.request['sourceOracle'] = saved

    def test_restore_rejects_each_install_authority_before_inspection_or_http(self):
        self.restore()
        for key, value in (('acceptanceTokenFile', str(self.token)), ('renewalWaitSeconds', 2)):
            with self.subTest(key=key):
                self.request['context'][key] = value
                with self.assertRaisesRegex(ValueError, 'cannot borrow public write or renewal authority'):
                    self.probe()
                del self.request['context'][key]
        self.assertEqual([], self.inspections)
        self.assertEqual([], self.calls)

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

import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

SPEC = importlib.util.spec_from_file_location("d05_adapter", Path(__file__).resolve().parents[1] / "runners/d05_identity_common.py")
adapter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adapter)


class NativeFixture:
    """Behavioral transport fixture, never used by the production adapter."""
    origin = "https://keeper:8443"
    def __init__(self, tokens):
        self.tokens = tokens
        self.records = {}
        self.observations = []
        self.stale_accepted = False
        self.rogue_allowed = False
        self.missing_metadata_grants_id = None

    def call(self, method, path, token, body=None, expected=200):
        actor = self.tokens.get(token)
        parts = path.split("/")
        status, result = 200, {}
        if actor is None:
            status = 403
        elif path == "/api/items" and method == "POST":
            item = str(len(self.records) + 1).zfill(8) + "-1111-4111-8111-111111111111"
            meta = {"id": item, "owner": actor, "grants": []}
            self.records[item] = {"metadata": meta, "value": body["value"], "version": 1}
            result = copy.deepcopy(meta)
        elif path == "/api/items" and method == "GET":
            result = [copy.deepcopy(r["metadata"]) for r in self.records.values() if r["metadata"]["owner"] == actor]
            for metadata in result:
                if metadata["id"] == self.missing_metadata_grants_id:
                    del metadata["grants"]  # Malformed response only; backing record stays valid for GET /api/items/{id}.
        else:
            record = self.records[parts[3]]
            meta = record["metadata"]
            owner = actor == meta["owner"]
            grants = [g for g in meta["grants"] if g["recipient"] == actor]
            rights = {"READ", "EDIT", "SHARE"} if owner else {right for g in grants for right in g["rights"]}
            action = parts[4] if len(parts) == 5 else None
            if method == "GET" and ("READ" in rights or self.rogue_allowed):
                result = {"version": record["version"]} if action == "version" else {"value": record["value"]}
            elif method == "PUT" and "EDIT" in rights:
                if body["expectedVersion"] != record["version"] and not self.stale_accepted:
                    status = 409
                else:
                    record["value"] = body["value"]
                    record["version"] += 1
            elif action == "share" and "SHARE" in rights:
                meta["grants"] = [copy.deepcopy(body)]
                record["version"] += 1
                result = copy.deepcopy(meta)
            elif action == "revoke" and "SHARE" in rights:
                meta["grants"] = []
                record["version"] += 1
                result = copy.deepcopy(meta)
            elif action == "rotate" and owner:
                meta["grants"] = []
                record["value"] = body["value"]
                record["version"] += 1
                result = copy.deepcopy(meta)
            else:
                status = 403
        self.observations.append({"method": method, "path": path, "status": status})
        adapter.need(status == expected, "fixture API status mismatch")
        return result


class QualifiedIdentityAdaptersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        principals = [{"issuer": "https://identity/realms/p0v3", "subject": subject, "kind": kind}
                      for subject, kind in (("owner", "HUMAN"), ("agent", "AGENT"), ("outsider", "HUMAN"))]
        self.tokens = ["synthetic-" + p["subject"] + "-bearer-123456789012345" for p in principals]
        self.api = NativeFixture(dict(zip(self.tokens, principals)))
        self.context = {"endpoint": {"origin": self.api.origin}}
        for name, token in zip(("humanBearerFile", "agentBearerFile", "outsiderBearerFile"), self.tokens):
            path = self.root / name
            path.write_text(token)
            path.chmod(0o600)
            self.context[name] = str(path)
        bundle = self.root / "bundle.json"
        bundle.write_bytes(adapter.encoded({"request": {"id": "q-111111111111"}}))
        bundle.chmod(0o600)
        self.context.update(sourceBundleFile=str(bundle), sourceBundleSha256=adapter.sha(bundle.read_bytes()))

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, target="keykeeper", phase="INSTALL", oracle=None):
        required = ({"human-agent-sharing", "cas-conflict", "grant-revocation", "credential-rotation"} if target == "keykeeper"
                    else {"distinct-principals", "capability-parity", "sharing-revocation"}) | {"authorization-denial"}
        if phase == "RESTORE":
            required |= {"source-oracle-readback", "restore-isolation", "bootstrap-not-replayed"}
        return {"schemaVersion": 1, "url": self.api.origin, "artifactDirectory": str(self.root),
                "context": self.context, "sourceOracle": oracle,
                "invocation": {"serviceId": target, "surface": "HEADLESS", "variant": "NATIVE", "journey": "workflow",
                               "invocationId": "unit-only", "requiredAssertions": sorted(required),
                               "binding": {"phase": phase, "generationId": "q-111111111111" if phase == "INSTALL" else "q-222222222222"}}}

    def test_native_install_proves_cas_denial_rotation_and_both_principal_capabilities(self):
        for target in ("keykeeper", "human-agent-authorization"):
            assertions, oracle = adapter.workflow(self.request(target), self.api)
            self.assertTrue(all(assertions.values()))
            self.assertEqual(2, len(oracle["records"]))
            self.assertEqual({"HUMAN", "AGENT"}, {r["owner"]["kind"] for r in oracle["records"]})
            self.assertTrue(any(c["status"] == 409 for c in self.api.observations))
            self.assertTrue(any(c["status"] == 403 for c in self.api.observations))
            for token in self.tokens:
                self.assertNotIn(token, json.dumps(oracle))
            for record in self.api.records.values():
                self.assertNotIn(record["value"], json.dumps(oracle))

    def test_restore_reads_original_fixture_without_create_and_preserves_exact_oracle(self):
        _, oracle = adapter.workflow(self.request(), self.api)
        self.api.observations.clear()
        check = Mock(return_value={"restore-isolation": True, "bootstrap-not-replayed": True})
        assertions, observed = adapter.workflow(self.request(phase="RESTORE", oracle=oracle), self.api, check)
        self.assertEqual(oracle, observed)
        self.assertTrue(assertions["source-oracle-readback"])
        check.assert_called_once()
        self.assertFalse(any(c["method"] == "POST" and c["path"] == "/api/items" for c in self.api.observations))

    def test_restore_original_state_preflight_rejects_second_value_stale_or_missing_grants_without_writes(self):
        check = Mock(return_value={"restore-isolation": True, "bootstrap-not-replayed": True})
        for target in ("keykeeper", "human-agent-authorization"):
            self.api.records.clear()
            _, oracle = adapter.workflow(self.request(target), self.api)
            original = copy.deepcopy(self.api.records)
            second = oracle["records"][1]["id"]
            for defect in ("changed-second-value", "stale-second-grant", "missing-second-grants"):
                with self.subTest(target=target, defect=defect):
                    self.api.records = copy.deepcopy(original)
                    self.api.missing_metadata_grants_id = None
                    if defect == "changed-second-value":
                        self.api.records[second]["value"] = "source-only-mutation"
                    elif defect == "stale-second-grant":
                        self.api.records[second]["metadata"]["grants"] = [{
                            "recipient": oracle["records"][0]["owner"], "rights": ["READ"]}]
                    else:
                        self.api.missing_metadata_grants_id = second
                    self.api.observations.clear()
                    with self.assertRaises(RuntimeError):
                        adapter.workflow(self.request(target, "RESTORE", oracle), self.api, check)
                    self.assertTrue(any(c["method"] == "GET" and second in c["path"]
                                        for c in self.api.observations))
                    self.assertFalse(any(c["method"] in {"POST", "PUT"} for c in self.api.observations))
            self.api.records = copy.deepcopy(original)
            self.api.missing_metadata_grants_id = None
            self.api.observations.clear()

    def test_restore_isolation_failure_precedes_any_application_write(self):
        _, oracle = adapter.workflow(self.request(), self.api)
        self.api.observations.clear()
        with self.assertRaises(RuntimeError):
            adapter.workflow(self.request(phase="RESTORE", oracle=oracle), self.api, Mock(side_effect=RuntimeError("isolation")))
        self.assertEqual([], self.api.observations)

    def test_unknown_assertion_or_browser_variant_refused_before_effects(self):
        request = self.request()
        request["invocation"]["requiredAssertions"].append("not-implemented")
        with self.assertRaises(RuntimeError):
            adapter.workflow(request, self.api)
        request = self.request()
        request["invocation"]["variant"] = "BROWSER"
        with self.assertRaises(RuntimeError):
            adapter.workflow(request, self.api)
        self.assertEqual([], self.api.observations)

    def test_real_semantics_not_inferred_from_transport_success(self):
        self.api.stale_accepted = True
        with self.assertRaises(RuntimeError):
            adapter.workflow(self.request(), self.api)
        self.api.stale_accepted = False
        self.api.rogue_allowed = True
        with self.assertRaises(RuntimeError):
            adapter.workflow(self.request(), self.api)

    def test_private_source_closure_rejects_tampering_and_links(self):
        self.context["sourceBundleSha256"] = "a" * 64
        with self.assertRaises(RuntimeError):
            adapter.workflow(self.request(), self.api)
        path = self.root / "public"
        path.write_text("not private")
        path.chmod(0o644)
        with self.assertRaises(RuntimeError):
            adapter.read(path)
        link = self.root / "link"
        link.symlink_to(self.root / "humanBearerFile")
        with self.assertRaises(RuntimeError):
            adapter.read(link)

    def test_restore_admission_checks_actual_cohort_networks_and_bridge_absence(self):
        base = self.root / "generations"
        base.mkdir(mode=0o700)
        source_id, target_id = "q-111111111111", "q-222222222222"
        for generation in (source_id, target_id):
            (base / generation).mkdir(mode=0o700)
        def bundle(generation, owner, fingerprint):
            return {"request": {"id": generation, "store": "CANONICAL_V2"}, "members": [
                {"member": {"name": owner}, "runtimeFingerprint": fingerprint,
                 "spec": {"processes": [{"id": "keeper", "oneShot": False}]}}]}
        source = bundle(source_id, "source", "a" * 64)
        target = bundle(target_id, "target", "b" * 64)
        source_hash = adapter.sha(adapter.encoded(source))
        target["recoverySourceKopia"] = {"generation": source_id, "bundleSha256": source_hash}
        adapter.save(base / source_id / "bundle.json", source)
        adapter.save(base / target_id / "bundle.json", target)
        tool = self.root / "podman"
        tool.write_bytes(b"synthetic-unit-tool")
        tool_hash = adapter.sha(tool.read_bytes())
        binding = {"generation": target_id}
        context = {"recovery": {"binding": binding, "secretsModule": "unit-only", "recoveryModule": "unit-only",
                   "podman": str(tool), "podmanSha256": tool_hash, "sudo": str(tool), "sudoSha256": tool_hash,
                   "targetContainers": ["p0v3-live-target-keeper"], "sourceContainers": ["p0v3-live-source-keeper"]}}
        verifier = SimpleNamespace(GENERATION_BASE=base, verify_recovery=Mock())
        bridge = False
        def run(argv, **kwargs):
            if "container" in argv:
                target_side = argv[-1] == "p0v3-live-target-keeper"
                owner, fp, network = ("target", "b" * 64, "target-net") if target_side else ("source", "a" * 64, "source-net")
                result = [{"Name": "p0v3-live-" + owner + "-keeper", "Config": {"Labels": {
                    "io.p0v3.private-deployment": owner, "io.p0v3.runtime-fingerprint": fp}},
                    "NetworkSettings": {"Networks": {network: {}}}}]
                return SimpleNamespace(stdout=json.dumps(result).encode())
            if "network" in argv:
                return SimpleNamespace(stdout=json.dumps([{"name": "source-net", "internal": True},
                                                           {"name": "target-net", "internal": True}]).encode())
            self.assertIn("ps", argv)
            ident = "a" * 12 if bridge or "network=source-net" in argv else "b" * 12
            return SimpleNamespace(stdout=(ident + "\n").encode())
        request = self.request(phase="RESTORE")
        oracle = {"generationId": source_id, "sourceBundleSha256": source_hash}
        with patch.object(adapter, "_module", side_effect=lambda name, *args: verifier), patch.object(adapter.subprocess, "run", side_effect=run):
            self.assertEqual({"restore-isolation": True, "bootstrap-not-replayed": True},
                             adapter.restore_admission(context, request["invocation"], oracle))
            verifier.verify_recovery.assert_called_with(binding)
            bridge = True
            with self.assertRaises(RuntimeError):
                adapter.restore_admission(context, request["invocation"], oracle)

    def test_current_identity_secrets_source_is_pinned_and_modified_bytes_are_rejected(self):
        source = Path(__file__).resolve().parents[2] / "platform/scripts/identity_secrets.py"
        original = source.read_bytes()
        self.assertEqual(adapter.SECRETS_SHA256, adapter.sha(original))
        changed = self.root / "changed-identity-secrets.py"
        changed.write_bytes(original + b"\n# modified source must not load\n")
        with self.assertRaisesRegex(RuntimeError, "Recovery verifier source changed"):
            adapter._module("changed_identity_secrets", changed, adapter.SECRETS_SHA256)

    def test_source_modules_must_match_compiled_pins(self):
        source = self.root / "module.py"
        source.write_text("raise RuntimeError('must not execute')")
        with self.assertRaises(RuntimeError) as caught:
            adapter._module("unit_never_loaded", source, "0" * 64)
        self.assertNotIn("must not execute", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

"""Native Keykeeper and human/agent semantics; no mock-backed production path."""
import argparse
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import urllib.parse

LIMIT = 1024 * 1024
# Source closure pins are populated when the adapter is sealed; no caller-selected verifier implementation.
RECOVERY_SHA256 = "a7e3156b2a17207d83d75a9073a3ba8d6b01e4628caf73d63483db666ff415ed"
SECRETS_SHA256 = "cc17e11b41b8e7321e566d15834b503f225b46af560faf3a2d61e6293d436675"


def need(value, message="Native identity assertion failed"):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def read(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid()
             and info.st_nlink == 1 and info.st_size <= LIMIT, "Unsafe private input")
        data = os.read(fd, LIMIT + 1)
        need(len(data) == info.st_size)
        return data
    finally:
        os.close(fd)


def load(path):
    return json.loads(read(path))


def save(path, value):
    path = Path(path)
    need(path.parent.resolve() == path.parent and stat.S_IMODE(path.parent.stat().st_mode) == 0o700 and
         path.parent.stat().st_uid == os.getuid())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())


class Api:
    def __init__(self, config):
        url = urllib.parse.urlsplit(config["origin"])
        need(url.scheme == "https" and url.hostname and url.username is None and url.password is None and
             url.path in ("", "/") and not url.query and not url.fragment, "Exact HTTPS origin required")
        self.origin = config["origin"].rstrip("/")
        self.host, self.port = url.hostname, url.port or 443
        self.pin = config["leafSha256"]
        need(re.fullmatch(r"[a-f0-9]{64}", self.pin))
        self.context = ssl.create_default_context(cadata=read(config["caFile"]).decode("ascii"))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.observations = []

    def call(self, method, path, token, body=None, expected=200):
        need(path.startswith("/api/") and "?" not in path and "#" not in path)
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=15)
        try:
            conn.connect()
            need(sha(conn.sock.getpeercert(binary_form=True)) == self.pin, "Leaf identity changed")
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
            conn.request(method, path, body=None if body is None else encoded(body), headers=headers)
            response = conn.getresponse()
            raw = response.read(LIMIT + 1)
            self.observations.append({"method": method, "path": path, "status": response.status})
            need(len(raw) <= LIMIT and response.status == expected, "Unexpected native API outcome")
            return json.loads(raw) if raw else {}
        finally:
            conn.close()


def _module(name, path, expected):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path and path.is_file() and sha(path.read_bytes()) == expected,
         "Recovery verifier source changed")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def restore_admission(context, invocation, oracle):
    config = context["recovery"]
    _module("identity_secrets", config["secretsModule"], SECRETS_SHA256)
    verifier = _module("identity_recovery", config["recoveryModule"], RECOVERY_SHA256)
    binding = config["binding"]
    need(binding["generation"] == invocation["binding"]["generationId"] and
         oracle["generationId"] != binding["generation"])
    verifier.verify_recovery(binding)
    # Compare the original source identity, not a replacement source prepared for this test.
    target = load(verifier.GENERATION_BASE / binding["generation"] / "bundle.json")
    lineage = target["recoverySourceKopia"]
    need(lineage["generation"] == oracle["generationId"] and lineage["bundleSha256"] == oracle["sourceBundleSha256"])
    # Native container/network observations establish actual isolation, not caller booleans.
    tool = Path(config["podman"])
    need(tool.is_absolute() and tool.resolve() == tool and sha(tool.read_bytes()) == config["podmanSha256"])
    sudo = Path(config["sudo"])
    need(sudo.is_absolute() and sudo.resolve() == sudo and sha(sudo.read_bytes()) == config["sudoSha256"])
    need(target["request"].get("store") == "CANONICAL_V2", "Canonical isolated store required")
    prefix = [str(sudo), "-n", str(tool), "--remote=false",
              "--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf",
              "--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph",
              "--runroot=/run/p0-v3-canonical-v2/store",
              "--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks"]
    def inspect(kind, names):
        need(names and all(re.fullmatch(r"[a-zA-Z0-9_.-]{1,160}", name) for name in names))
        result = subprocess.run(prefix + [kind, "inspect"] + names, check=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=30, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        need(len(result.stdout) <= LIMIT)
        result = json.loads(result.stdout)
        need(len(result) == len(names))
        return result
    target_names = config["targetContainers"]
    source_names = config["sourceContainers"]
    need(set(target_names).isdisjoint(source_names))
    target_containers = inspect("container", target_names)
    source_containers = inspect("container", source_names)
    # Exact cohort names and fingerprints are derived from anchored source/target manifests.
    parent = load(verifier.GENERATION_BASE / lineage["generation"] / "bundle.json")
    def expected(bundle):
        return {(pin["member"]["name"], pin["runtimeFingerprint"], process["id"])
                for pin in bundle["members"] for process in pin["spec"]["processes"] if not process.get("oneShot", False)}
    def observed(containers):
        found = set()
        for container in containers:
            labels = container["Config"]["Labels"]
            name = container["Name"].lstrip("/")
            owner = labels["io.p0v3.private-deployment"]
            need(name.startswith("p0v3-live-" + owner + "-"))
            found.add((owner, labels["io.p0v3.runtime-fingerprint"], name[len("p0v3-live-" + owner + "-"):]))
        need(len(found) == len(containers))
        return found
    need(observed(target_containers) == expected(target) and observed(source_containers) == expected(parent))
    target_nets = {n for c in target_containers for n in c["NetworkSettings"]["Networks"]}
    source_nets = {n for c in source_containers for n in c["NetworkSettings"]["Networks"]}
    need(target_nets and source_nets and target_nets.isdisjoint(source_nets))
    networks = inspect("network", sorted(target_nets | source_nets))
    need(all(n.get("internal") is True for n in networks))
    # A dual-attached probe/sidecar would bridge the otherwise distinct network sets.
    def network_members(names):
        members = set()
        for name in sorted(names):
            result = subprocess.run(prefix + ["ps", "-a", "--filter", "network=" + name, "--format", "{{.ID}}"],
                                    check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                                    env={"PATH": "/usr/bin:/bin", "LANG": "C"})
            need(len(result.stdout) <= LIMIT)
            ids = result.stdout.decode().splitlines()
            need(all(re.fullmatch(r"[a-f0-9]{12,64}", value) for value in ids))
            members.update(ids)
        return members
    target_members, source_members = network_members(target_nets), network_members(source_nets)
    need(target_members and source_members and target_members.isdisjoint(source_members), "Source/target bridge detected")
    return {"restore-isolation": True, "bootstrap-not-replayed": True}


def workflow(request, api, restore_check=restore_admission):
    invocation, context = request["invocation"], request["context"]
    target = invocation["serviceId"]
    need(target in {"keykeeper", "human-agent-authorization"} and invocation["surface"] == "HEADLESS" and
         invocation["variant"] == "NATIVE" and invocation["journey"] == "workflow")
    need(request["url"].rstrip("/") == api.origin)
    phase = invocation["binding"]["phase"]
    need(phase in {"INSTALL", "RESTORE"})
    required = ({"human-agent-sharing", "cas-conflict", "grant-revocation", "credential-rotation"} if target == "keykeeper"
                else {"distinct-principals", "capability-parity", "sharing-revocation"}) | {"authorization-denial"}
    if phase == "RESTORE":
        required |= {"restore-isolation", "bootstrap-not-replayed", "source-oracle-readback"}
    need(set(invocation["requiredAssertions"]) == required, "Unsupported semantic request")
    tokens = [read(context[name]).decode().strip() for name in ("humanBearerFile", "agentBearerFile", "outsiderBearerFile")]
    need(len(set(tokens)) == 3 and all(len(token) >= 24 and "\n" not in token and "\r" not in token for token in tokens))
    source = request.get("sourceOracle")
    assertions = {}
    if phase == "INSTALL":
        need(source is None)
        raw = read(context["sourceBundleFile"])
        bundle = json.loads(raw)
        need(sha(raw) == context["sourceBundleSha256"] and bundle["request"]["id"] == invocation["binding"]["generationId"])
        records = []
        for token in tokens[:2]:
            old = "synthetic-initial-" + secrets.token_hex(24)
            item = api.call("POST", "/api/items", token, {"value": old})
            value = "synthetic-rotated-" + secrets.token_hex(24)
            records.append({"id": item["id"], "owner": item["owner"], "initialSha256": sha(old.encode()), "valueSha256": sha(value.encode())})
            api.call("POST", "/api/items/" + item["id"] + "/rotate", token, {"value": value})
        oracle = {"schemaVersion": 1, "generationId": invocation["binding"]["generationId"],
                  "sourceBundleSha256": sha(raw), "records": records}
    else:
        need(isinstance(source, dict) and source.get("schemaVersion") == 1 and len(source.get("records", [])) == 2)
        oracle = source
        assertions.update(restore_check(context, invocation, oracle))
    records = oracle["records"]
    human, agent = [r["owner"] for r in records]
    need(human["kind"] == "HUMAN" and agent["kind"] == "AGENT" and human["issuer"] == agent["issuer"] and
         human["subject"] != agent["subject"], "Distinct native principal bindings required")
    # Read BOTH original records and their revoked grants before any capability mutation.
    # Keykeeper's metadata.toJson() always emits `grants`, even when empty; a missing
    # field is not evidence of a completed source rotation/revocation.
    original_values = []
    for index, record in enumerate(records):
        token, recipient = tokens[index], tokens[1 - index]
        need(re.fullmatch(r"[a-f0-9-]{36}", record["id"]))
        path = "/api/items/" + record["id"]
        value = api.call("GET", path, token)["value"]
        need(sha(value.encode()) == record["valueSha256"] != record["initialSha256"], "Original rotated value not recovered")
        listed = api.call("GET", "/api/items", token)
        need(isinstance(listed, list) and all(isinstance(m, dict) and "id" in m for m in listed),
             "Original metadata listing missing")
        metadata = [m for m in listed if m["id"] == record["id"]]
        need(len(metadata) == 1 and metadata[0].get("owner") == record["owner"] and
             metadata[0].get("retired") in (None, False) and
             type(metadata[0].get("grants")) is list and metadata[0]["grants"] == [],
             "Original owner or revoked grants not recovered")
        api.call("GET", path, recipient, expected=403)
        api.call("GET", path, tokens[2], expected=403)
        api.call("GET", path, "invalid-token", expected=403)
        original_values.append(value)
    # Only after complete original readback run the same real capability flow in both directions.
    for index, record in enumerate(records):
        token, recipient = tokens[index], tokens[1 - index]
        path = "/api/items/" + record["id"]
        value = original_values[index]
        grant = {"recipient": records[1 - index]["owner"], "rights": ["READ", "EDIT", "SHARE"]}
        api.call("POST", path + "/share", token, grant)
        need(api.call("GET", path, recipient)["value"] == value)
        version = api.call("GET", path + "/version", recipient)["version"]
        api.call("PUT", path, recipient, {"value": value, "expectedVersion": version})
        api.call("PUT", path, recipient, {"value": "must-not-commit", "expectedVersion": version}, expected=409)
        need(api.call("GET", path, token)["value"] == value)
        # Same SHARE right for agent/human; neither can take owner-only lifecycle authority.
        api.call("POST", path + "/share", recipient, grant)
        api.call("POST", path + "/rotate", recipient, {"value": "must-not-commit"}, expected=403)
        api.call("POST", path + "/revoke", token, {"recipient": records[1 - index]["owner"]})
        api.call("GET", path, recipient, expected=403)
        api.call("POST", path + "/share", token, grant)
        rotated = api.call("POST", path + "/rotate", token, {"value": value})
        need(rotated["grants"] == [])
        api.call("GET", path, recipient, expected=403)
        need(sha(api.call("GET", path, token)["value"].encode()) == record["valueSha256"])
    if target == "keykeeper":
        assertions.update({name: True for name in ("human-agent-sharing", "cas-conflict", "grant-revocation", "credential-rotation")})
    else:
        assertions.update({name: True for name in ("distinct-principals", "capability-parity", "sharing-revocation")})
    assertions["authorization-denial"] = True
    if phase == "RESTORE":
        assertions["source-oracle-readback"] = True
    need(set(assertions) == set(invocation["requiredAssertions"]), "Unsupported/missing semantic assertion")
    return assertions, oracle


def main(target, argv=None):
    need(__debug__, "Optimized Python prohibited")
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True, type=Path)
    parser.add_argument("--result", required=True, type=Path)
    args = parser.parse_args(argv)
    request = load(args.request)
    need(request["schemaVersion"] == 1 and request["invocation"]["serviceId"] == target)
    root = Path(request["artifactDirectory"])
    need(root.is_absolute() and root.resolve() == root and stat.S_IMODE(root.stat().st_mode) == 0o700 and
         root.stat().st_uid == os.getuid())
    need(args.result.parent == root and not args.result.exists())
    # Durable no-replay sentinel precedes any external effect; errors never remove it.
    save(root / "d05-identity-intent.json", {"invocationId": request["invocation"]["invocationId"], "requestSha256": sha(read(args.request))})
    api = Api(request["context"]["endpoint"])
    assertions, oracle = workflow(request, api)
    evidence = root / "d05-native-observations.json"
    save(evidence, {"invocationId": request["invocation"]["invocationId"], "requests": api.observations})
    save(args.result, {"schemaVersion": 1, "invocationId": request["invocation"]["invocationId"],
                       "assertions": assertions, "oracle": oracle,
                       "artifacts": {evidence.name: sha(read(evidence)), "d05-identity-intent.json": sha(read(root / "d05-identity-intent.json"))}})

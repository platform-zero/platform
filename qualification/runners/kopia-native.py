#!/usr/bin/python3
"""Invocation-bound read-only Kopia proof. Never creates a repository/snapshot or rewrites pins."""
import sys
if sys.flags.optimize:
    raise SystemExit("optimized Python is refused")
import hashlib
import json
import itertools
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import tempfile

ASSERTIONS = {"encrypted-snapshot", "full-file-verification", "wrong-key-denial", "authorization-denial"}
RESTORE_ASSERTIONS = {"source-oracle-readback", "restore-isolation", "bootstrap-not-replayed"}


def bounded_run(argv, **kwargs):
    """Own process group only; timeout/interruption never retries an operation or leaves its browser running."""
    timeout = kwargs.pop("timeout")
    if kwargs.pop("check", False):
        raise ValueError("explicit result checking required")
    data = kwargs.pop("input", None)
    if data is not None:
        kwargs["stdin"] = subprocess.PIPE
    process = subprocess.Popen(argv, start_new_session=True, **kwargs)
    try:
        output, error = process.communicate(data, timeout=timeout)
        return subprocess.CompletedProcess(argv, process.returncode, output, error)
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        raise


def private_file(path, maximum=1048576):
    path = Path(path)
    info = path.lstat()
    if not path.is_absolute() or path.resolve() != path or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077 or not 0 < info.st_size <= maximum:
        raise ValueError("unsafe private input")
    return path.read_bytes()


def private_dir(path):
    path = Path(path)
    info = path.lstat()
    if not path.is_absolute() or path.resolve() != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("unsafe private directory")
    return path


def save(path, data):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def controller_distribution(context, owner=0):
    """Same root-owned descriptor closure as PinnedBackupController; owner injection is unit-only."""
    controller = Path(context["controllerDirectory"])
    def guard(path, mode, directory=False):
        info = path.lstat()
        if not path.is_absolute() or path.resolve() != path or info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode or (not stat.S_ISDIR(info.st_mode) if directory else not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            raise ValueError("unsafe controller closure")
    for path in (controller, controller / "bin", controller / "lib"):
        guard(path, 0o755, True)
    descriptor = controller / "controller.json"
    guard(descriptor, 0o644)
    if not 0 < descriptor.stat().st_size <= 1048576:
        raise ValueError("oversized controller descriptor")
    data = descriptor.read_bytes()
    if hashlib.sha256(data).hexdigest() != context["controllerSha256"]:
        raise ValueError("controller descriptor anchor mismatch")
    declared = json.loads(data)
    if not 2 <= len(declared) <= 32 or not {"bin/p0-v3-platform", "lib/p0-v3-platform.jar"}.issubset(declared):
        raise ValueError("exact controller closure required")
    actual = {str(path.relative_to(controller)) for path in itertools.islice(controller.rglob("*"), 38)}
    if actual != set(declared) | {"bin", "lib", "controller.json"}:
        raise ValueError("undeclared controller artifact")
    for relative, pin in declared.items():
        if not re.fullmatch(r"(bin|lib)/[A-Za-z0-9_.-]+", relative) or set(pin) != {"mode", "sha256"}:
            raise ValueError("invalid controller descriptor")
        mode = 0o755 if relative == "bin/p0-v3-platform" else 0o644
        if pin["mode"] != mode:
            raise ValueError("invalid controller executable mode")
        path = controller / relative
        guard(path, mode)
        if not 0 < path.stat().st_size <= 268435456 or hashlib.sha256(path.read_bytes()).hexdigest() != pin["sha256"]:
            raise ValueError("controller closure changed")
    return controller


def restore_admission(request, receipt, execute, controller_owner=0):
    """Verify retained import markers AND fresh source/target controller audits; no effects or retries."""
    context = request["context"]["restore"]
    controller = controller_distribution(context, controller_owner)
    base = private_dir(context["generationBase"])
    runtime = private_dir(context["runtimeBase"])
    source_root = private_dir(base / receipt["generation"])
    source_bytes = private_file(source_root / "bundle.json")
    if hashlib.sha256(source_bytes).hexdigest() != receipt["bundleSha256"]:
        raise ValueError("original controller bundle differs from snapshot")
    source = json.loads(source_bytes)
    target_id = request["invocation"]["binding"]["generationId"]
    if not re.fullmatch(r"q-[a-f0-9]{12}", target_id) or target_id == receipt["generation"]:
        raise ValueError("fresh restore generation required")
    target_root = private_dir(base / target_id)
    target_bytes = private_file(target_root / "bundle.json")
    target_hash = hashlib.sha256(target_bytes).hexdigest()
    if target_hash != context["targetBundleSha256"]:
        raise ValueError("target controller anchor mismatch")
    target = json.loads(target_bytes)
    if target.get("recoverySourceKopia") != receipt or target.get("ownership") is not None or target.get("assemblySha256") is not None:
        raise ValueError("restore lineage or authority mismatch")
    stage = json.loads(private_file(target_root / "stage.result.json"))
    if stage.get("action") != "restore-import" or stage.get("passed") is not True or stage.get("failureType") is not None or stage.get("bundleSha256") != target_hash:
        raise ValueError("no completed import")
    for member in target["members"]:
        name = member["member"]["name"]
        if not re.fullmatch(re.escape(target_id) + r"-[a-z][a-z0-9-]{0,23}", name):
            raise ValueError("foreign recovered member")
        # A completed import establishes the volume lineage, not which processes ran.
        marker = ("p0v3-native-volume-import-v1\n" + member["runtimeFingerprint"] + "\n" + request["context"]["receiptSha256"] + "\n").encode()
        for suffix in ("intent", "complete"):
            if private_file(runtime / name / ("runtime.import." + suffix)) != marker:
                raise ValueError("native imported lineage changed")
    # Preserve the identity of source initializers even if a restored spec reclassifies one.
    original_initializers = {(m['member']['name'].removeprefix(receipt['generation'] + '-'), p['id'])
                             for m in source['members'] for p in m['spec']['processes'] if p.get('oneShot')}
    observations = []
    for bundle, digest, generation in ((source, receipt["bundleSha256"], receipt["generation"]), (target, target_hash, target_id)):
        result = execute([str(controller / "bin/p0-v3-platform"), "release", "generation-audit", generation, digest],
                         env={"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": str(controller), "JAVA_HOME": "/usr/lib/jvm/java-21-openjdk-amd64"}, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300, check=False)
        if result.returncode or len(result.stdout) > 1048576:
            raise ValueError("live restore audit failed")
        observed = json.loads(result.stdout)
        expected = {m["member"]["name"]: m for m in bundle["members"]}
        if (not expected or len(observed['members']) != len(expected) or len(bundle['members']) != len(expected) or
                observed['id'] != generation or observed['bundleSha256'] != digest or
                {m['name'] for m in observed['members']} != set(expected)):
            raise ValueError("foreign live generation audit")
        for member in observed["members"]:
            pin = expected[member["name"]]
            processes = pin['spec']['processes']
            ids = {p['id'] for p in processes}
            if (member['fingerprint'] != pin['runtimeFingerprint'] or len(ids) != len(processes) or
                    len(member['statuses']) != len(ids) or {p['id'] for p in member['statuses']} != ids):
                raise ValueError('live process cohort differs')
            if generation == target_id and any(p.get('oneShot', False) is not False or
                    (member['name'].removeprefix(target_id + '-'), p['id']) in original_initializers for p in processes):
                raise ValueError('restored initializer was not retired')
            if generation == receipt["generation"] and (not member["maintenanceId"] or any(p["state"] not in ("exited", "completed") for p in member["statuses"])):
                raise ValueError("source isolation not established")
        observations.append(observed)
    return observations


def probe(request, execute=bounded_run):
    invocation = request["invocation"]
    phase = invocation["binding"]["phase"]
    required = ASSERTIONS | (RESTORE_ASSERTIONS if phase == "RESTORE" else set())
    if request["schemaVersion"] != 1 or invocation["serviceId"] != "kopia" or invocation["surface"] != "HEADLESS" or invocation.get("variant") != "NATIVE" or set(invocation["requiredAssertions"]) != required:
        raise ValueError("foreign Kopia invocation")
    context = request["context"]
    binary = Path(context["kopiaBinary"])
    info = binary.lstat()
    if not binary.is_absolute() or binary.resolve() != binary or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > 268435456:
        raise ValueError("untrusted Kopia executable")
    if not re.fullmatch(r"[a-f0-9]{64}", context["kopiaSha256"]) or hashlib.sha256(binary.read_bytes()).hexdigest() != context["kopiaSha256"]:
        raise ValueError("Kopia executable pin mismatch")
    repository = private_dir(context["repository"])
    artifacts = private_dir(request["artifactDirectory"])
    custody = private_file(context["custodyFile"], 1024).decode("ascii")
    if not re.fullmatch(r"KOPIA_PASSWORD=[A-Za-z0-9_-]{24,256}\n", custody):
        raise ValueError("scoped repository custody required")
    password = custody.split("=", 1)[1].rstrip("\n")
    receipt = json.loads(private_file(context["receiptFile"]))
    if not re.fullmatch(r"[a-f0-9]{32,64}", receipt["snapshotId"]) or not re.fullmatch(r"[a-z0-9]{20,100}", receipt["rootObjectId"]) or not re.fullmatch(r"q-[a-f0-9]{12}", receipt["generation"]) or any(not re.fullmatch(r"[a-f0-9]{64}", receipt[key]) for key in ("bundleSha256", "manifestSha256")):
        raise ValueError("invalid immutable snapshot identity")
    if hashlib.sha256(private_file(context["receiptFile"])).hexdigest() != context["receiptSha256"]:
        raise ValueError("receipt anchor mismatch")
    phase = invocation["binding"]["phase"]
    if phase not in ("INSTALL", "RESTORE"):
        raise ValueError("unsupported phase")

    with tempfile.TemporaryDirectory(prefix="kopia-proof-") as temporary:
        home = Path(temporary)
        def run(arguments, key=password, config="correct.config", allow_denied=False):
            env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "HOME": str(home),
                   "KOPIA_CONFIG_PATH": str(home / config), "KOPIA_CACHE_DIRECTORY": str(home / (config + ".cache")),
                   "KOPIA_PASSWORD": key, "KOPIA_CHECK_FOR_UPDATES": "false"}
            result = execute([str(binary), "--disable-file-logging", "--no-persist-credentials"] + arguments,
                             env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             timeout=300, check=False)
            if len(result.stdout) + len(result.stderr) > 1048576:
                raise ValueError("oversized Kopia diagnostic")
            if not allow_denied and result.returncode != 0:
                raise ValueError("Kopia read-only operation failed; no retry")
            return result
        connect = ["repository", "connect", "filesystem", "--path=" + str(repository), "--readonly", "--no-check-for-updates"]
        run(connect)
        status = run(["repository", "status"]).stdout.decode("utf-8", "strict")
        if not re.search(r"(?m)^Encryption:\s+(AES256-GCM-HMAC-SHA256|CHACHA20-POLY1305-HMAC-SHA256)\s*$", status):
            raise ValueError("native encryption algorithm not established")
        listing = run(["snapshot", "list", "--all", "--json", "--show-identical"]).stdout
        matches = [value for value in json.loads(listing) if value["id"] == receipt["snapshotId"]]
        if len(matches) != 1:
            raise ValueError("original snapshot absent or duplicated")
        snapshot = matches[0]
        if snapshot.get("incomplete") or snapshot["rootEntry"]["obj"] != receipt["rootObjectId"] or snapshot["source"] != {
            "host": receipt["generation"], "userName": "p0v3", "path": "/source"
        }:
            raise ValueError("snapshot lineage mismatch")
        run(["snapshot", "verify", "--verify-files-percent=100"])
        denied = run(connect, key=secrets.token_hex(32), config="wrong.config", allow_denied=True)
        if denied.returncode == 0 or b"invalid repository password" not in denied.stderr.lower():
            raise ValueError("wrong-key cryptographic denial not established")
        oracle = {"snapshotId": receipt["snapshotId"], "rootObjectId": receipt["rootObjectId"],
                  "generation": receipt["generation"], "bundleSha256": receipt["bundleSha256"],
                  "manifestSha256": receipt["manifestSha256"]}
        if phase == "RESTORE" and request["sourceOracle"] != oracle:
            raise ValueError("restoration did not observe original encrypted snapshot")
        if phase == "INSTALL" and request["sourceOracle"] is not None:
            raise ValueError("installation cannot adopt a restore oracle")
        audits = restore_admission(request, receipt, execute) if phase == "RESTORE" else []
        # Never retain repository status (it may include configuration locations), password, or raw errors.
        evidence = json.dumps({"snapshot": snapshot, "restoreAudits": audits, "verifiedFilesPercent": 100,
                               "wrongKeyDenial": "invalid repository password"}, sort_keys=True).encode()
        save(artifacts / "kopia-verification.json", evidence)
        return {"schemaVersion": 1, "invocationId": invocation["invocationId"],
                "assertions": {name: True for name in sorted(required)},
                "artifacts": {"kopia-verification.json": hashlib.sha256(evidence).hexdigest()}, "oracle": oracle}


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    parser.add_argument("--result", required=True)
    args = parser.parse_args()
    result = Path(args.result)
    private_dir(result.parent)
    request = json.loads(private_file(args.request))
    save(result, json.dumps(probe(request), sort_keys=True).encode())


if __name__ == "__main__":
    main()

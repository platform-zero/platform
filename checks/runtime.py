"""Dispatch reviewed runtime checks to fresh boots of the two existing images."""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from functools import lru_cache
from pathlib import Path

from catalog import HERE, ROOT, RUNTIMES

# Only these support files and selected test sources cross the VM boundary.
COMMON = ("checks/python_cases.py", "checks/in_guest.py")
SUPPORT = {
    "services/firefly-importer": ("graph/resources/fragments/v3/firefly-iii/r5/guest-job-file.php",),
    "services/postgres": (
        "checks/db-python",
        "image/check-databases.py",
        "image/postgres-clients.json",
        "image/cold-site.py",
        "image/ovmf_test.py",
        "image/virtio_mem.py",
        "qualification/journey_core/disposable_vm.py",
        "qualification/full_stack/elastic_memory.py",
        "qualification/full_stack/owner_prelogin.py",
        "qualification/full_stack/database_probe.py",
        "qualification/integrity/completion.py",
        "qualification/integrity/schema.sh",
        "qualification/integrity/generation.py",
        "qualification/integrity/rehearse.py",
        "qualification/integrity/guest_trial.py",
    ),
    "services/valkey": ("checks/db-python", "image/guest/prepare-site.sh"),
    "workplace/base": (
        "workplace/clients/p0",
        "workplace/clients/documents.py",
        "workplace/clients/services.py",
        "workplace/clients/messaging.py",
        "workplace/clients/media.py",
        "workplace/clients/organizer.py",
        "workplace/tests/matrix_signing.py",
        "image/cold-site.py",
        "qualification/integrity/generation.py",
        "qualification/integrity/chat.py",
        "qualification/integrity/restore_device.py",
    ),
}


def role(s):
    return s.runtime.split("/")[0]


def settings(name):
    prefix = "CHECK_" + name.upper()
    return os.getenv(prefix + "_IMAGE", ""), os.getenv(prefix + "_SHA256", "")


def missing(s):
    name = role(s)
    path, pin = settings(name)
    prefix = "CHECK_" + name.upper()
    needs = ["qemu-system-x86_64", "qemu-img", "/usr/sbin/mke2fs", "/usr/sbin/e2fsck"]
    if name == "workplace":
        needs.append("/usr/sbin/tune2fs")
    if "age" in s.needs:
        needs.extend(["age", "age-keygen"])
    absent = [cmd for cmd in needs if not shutil.which(cmd)]
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        absent.append("/dev/kvm")
    for fw in ("CODE", "VARS"):
        file = f"/usr/share/OVMF/OVMF_{fw}_4M.fd"
        if not os.access(file, os.R_OK):
            absent.append(file)
    if not Path(path).is_absolute() or not Path(path).is_file() or Path(path).is_symlink():
        absent.append(prefix + "_IMAGE")
    if not re.fullmatch("[0-9a-f]{64}", pin):
        absent.append(prefix + "_SHA256")
    return absent


@contextlib.contextmanager
def verified_image(name):
    image, pin = settings(name)
    with open(image, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if hashlib.file_digest(stream, "sha256").hexdigest() != pin:
            raise ValueError(f"wrong {name} image SHA-256")
        # Keep the verified descriptor open across both qemu-img and the boot.
        root = Path(f"/proc/{os.getpid()}/fd/{stream.fileno()}")
        info = json.loads(
            subprocess.check_output(["qemu-img", "info", "-f", "qcow2", "--output=json", root], timeout=20)
        )
        if "backing-filename" in info or "data-file" in info["format-specific"]["data"]:
            raise ValueError("runtime checks require standalone QCOW2")
        yield root, pin
        if os.fstat(stream.fileno()).st_ctime_ns != meta.st_ctime_ns:
            raise ValueError("runtime image changed during verification")


@lru_cache(None)
def preflight(name):
    with verified_image(name) as (_, pin):
        return pin


def payload(target, suites):
    paths = set(COMMON)
    plan = []
    for s in suites:
        if not s.runtime or RUNTIMES.get(s.path) != s.runtime or s.lane != "extended":
            raise ValueError("unreviewed guest suite")
        paths.update(SUPPORT[s.runtime])
        paths.add(s.path)
        plan.append(
            {"path": s.path, "cases": s.cases, "runtime": s.runtime, "engine": s.engine, "needs": s.needs}
        )
    with tarfile.open(target, "x") as tar:

        def add(name, data, mode=0o444):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            tar.addfile(info, io.BytesIO(data))

        add("plan.json", json.dumps(plan, sort_keys=True).encode())
        for path in sorted(paths):
            source = ROOT / path
            if source.resolve(strict=True) != source or not source.is_file():
                raise ValueError("unsafe runtime source: " + path)
            add(path, source.read_bytes(), 0o555 if path == "checks/db-python" else 0o444)
        if any("age" in s.needs for s in suites):
            for tool in ("age", "age-keygen"):
                add("tools/" + tool, Path(shutil.which(tool)).read_bytes(), 0o555)


def decode(lines, suites, marker):
    if len(lines) != len(suites) + 1 or lines[-1] != marker:
        raise ValueError("incomplete guest evidence")
    results = {}
    for i, (s, line) in enumerate(zip(suites, lines[:-1], strict=True)):
        if not line.startswith(f"CHECK-ROW {i} "):
            raise ValueError("out-of-order guest evidence")
        row = json.loads(line.split(" ", 2)[2])
        if not isinstance(row, dict) or not row.keys() <= {
            "image",
            "guestMs",
            "exit",
            "observed",
            "blocked",
            "failures",
            "skipped",
            "location",
            "exception",
            "error",
            "line",
        }:
            raise ValueError("unexpected guest fields")
        if type(row.get("guestMs")) is not int or row["guestMs"] < 0:
            raise ValueError("invalid guest duration")
        if "error" not in row and (
            not re.fullmatch("[0-9a-f]{64}", str(row.get("image")))
            or type(row.get("exit")) is not int
            or not isinstance(row.get("observed"), list)
            or any(c not in s.cases for c in row["observed"])
            or any(row.get(flag, True) is not True for flag in ("blocked", "failures", "skipped"))
        ):
            raise ValueError("invalid guest evidence")
        results[s.path] = row
    return results


def execute(name, suites):
    # Import the existing, non-shipping diagnostic transport only on explicit VM execution.
    sys.path[:0] = [str(ROOT / "image"), str(ROOT / "qualification/journey_core")]
    import ovmf_test as vm
    from disposable_vm import vm_slot

    if not suites or any(role(s) != name or missing(s) for s in suites):
        raise ValueError("invalid runtime group")
    with (
        vm_slot(timeout=30),
        verified_image(name) as (root, pin),
        tempfile.TemporaryDirectory(
            prefix="p0-check-", dir=os.getenv("CHECK_TMPDIR", "/var/tmp")
        ) as scratch,
    ):
        work = Path(scratch).resolve()
        disk = work / "scratch.raw"
        archive = work / "checks.tar"
        payload(archive, suites)
        digest = vm.digest(archive)
        with disk.open("xb") as f:
            f.truncate(2 * 1024**3)
        workplace = name == "workplace"
        args = ["/usr/sbin/mke2fs", "-q", "-t", "ext4", "-L", "P0WORK" if workplace else "P0SITE"]
        if workplace:
            args += ["-O", "project"]
        subprocess.run([*args, disk], check=True, timeout=40, capture_output=True)
        if workplace:
            subprocess.run(
                ["/usr/sbin/tune2fs", "-Q", "prjquota", disk], check=True, timeout=40, capture_output=True
            )
        marker = "CHECK-DONE " + digest

        def project(line):
            if line.startswith("CHECK-ERROR "):
                raise ValueError("guest setup failed: " + line[:48])
            if line.startswith("CHECK-"):
                return line

        with contextlib.redirect_stdout(io.StringIO()):
            vm.boot(
                work,
                root,
                disk,
                "checks",
                marker,
                name,
                observer=HERE / "observe.sh",
                memory_mib=6144,
                observer_args=(archive.stat().st_size, digest),
                check_payload=archive,
                observer_seconds=1100,
                boot_seconds=1200,
                shutdown_seconds=90,
                independent=True,
                hold_prepare=not workplace,
                observer_uart=True,
                serial_project=project,
            )
        subprocess.run(["/usr/sbin/e2fsck", "-fn", disk], check=True, timeout=60, capture_output=True)
        lines = (work / "checks.serial.log").read_text().splitlines()
        rows = decode(lines, suites, marker)
        for row in rows.values():
            row.update(imageSha256=pin, payloadSha256=digest, shutdown="clean")
        return rows

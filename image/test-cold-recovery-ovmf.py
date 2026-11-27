#!/usr/bin/env python3
"""Opt-in disposable KVM smoke of the graph slice, using a new private run directory."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import time
import uuid

HERE = Path(__file__).resolve().parent
FIRMWARE = Path("/usr/share/OVMF")
IMAGES = ("bundle.json", "bundle.sig", "caddy.oci", "valkey.oci")


def need(condition, error):
    if not condition:
        raise RuntimeError(error)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def call(args, *, failure=None, capture=False, timeout=120):
    args = list(map(str, args))
    print("+", shlex.join(args), flush=True)
    result = subprocess.run(args, check=False, capture_output=capture or failure is not None, text=True, timeout=timeout)
    if failure is not None:
        need(result.returncode != 0 and failure in result.stderr, "command did not fail for expected reason")
        print(result.stderr.strip(), flush=True)
    else:
        result.check_returncode()
    return result.stdout


def powerdown(path):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(4)
        connection.connect(str(path))
        with connection.makefile("rwb") as wire:
            wire.readline()
            for command in ("qmp_capabilities", "system_powerdown"):
                payload = json.dumps({"execute": command}).encode()
                wire.write(payload + b"\n")
                wire.flush()
                while True:
                    reply = json.loads(wire.readline())
                    need("error" not in reply, f"QMP failed on {command}")
                    if "return" in reply:
                        break


def diagnostics(phase, observer, seconds=45):
    unit = f"""[Unit]
Description=Test-only encrypted recovery observer
ConditionPathExists=!/etc/initrd-release
Requires=p0-appliance.service
After=p0-appliance.service p0-update.service
[Service]
Type=oneshot
LoadCredential=p0-cold-script
ExecStart=/bin/bash %d/p0-cold-script {phase}
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec={seconds}
"""
    credentials = {
        "systemd.extra-unit.p0-cold-observe.service": unit.encode(),
        "systemd.unit-dropin.multi-user.target": b"[Unit]\nWants=p0-cold-observe.service\n",
        "p0-cold-script": observer.read_bytes(),
    }
    args = []
    for name, value in credentials.items():
        args += ["-smbios", f"type=11,value=io.systemd.credential.binary:{name}={base64.b64encode(value).decode()}"]
    return args


def boot(w, root, disk, name, marker, phase=None, while_running=None, observer=None, memory_mib=2048,
         boot_seconds=135, custody=None):
    need(memory_mib in (2048, 3072, 4096), "unsupported disposable guest memory budget")
    need(0 < boot_seconds <= 360, "unsupported disposable guest boot deadline")
    qmp = w / (name + ".sock")
    need(len(os.fsencode(qmp)) < 108, "run path too long for QMP socket")
    variables = w / (name + ".vars.fd")
    shutil.copyfile(FIRMWARE / "OVMF_VARS_4M.fd", variables)
    serial = w / (name + ".serial.log")
    args = ["qemu-system-x86_64", "-name", f"p0-cold-{name}", "-nodefaults", "-machine", "q35,accel=kvm",
            "-cpu", "host", "-m", str(memory_mib), "-smp", "2", "-display", "none", "-monitor", "none", "-nic", "none",
            "-qmp", f"unix:{qmp},server=on,wait=off", "-serial", f"file:{serial}",
            "-drive", f"if=pflash,format=raw,readonly=on,file={FIRMWARE / 'OVMF_CODE_4M.fd'}",
            "-drive", f"if=pflash,format=raw,file={variables}",
            "-drive", f"if=virtio,format=qcow2,readonly=on,file={root}",
            "-drive", f"if=virtio,format=raw,file={disk}"]
    if phase:
        args += diagnostics(phase, observer or HERE / "tests/cold-site-probe.sh", 180 if custody else 45)
    if custody is not None:
        need(phase is not None and while_running is not None and custody.parent == w
             and len(os.fsencode(custody)) < 108 and not custody.exists(), 'invalid disposable custody socket')
        args += ['-device', 'virtio-serial-pci', '-chardev',
                 f'socket,id=custody,path={custody},server=on,wait=off',
                 '-device', 'virtserialport,chardev=custody,name=p0.test.custody']
    (w / (name + ".command.json")).write_text(json.dumps(args, indent=2) + "\n")
    print(f"boot: {name} ({'diagnostic' if phase else 'release only'}), command in {name}.command.json", flush=True)
    with (w / (name + ".qemu.log")).open("wb") as errors:
        p = subprocess.Popen(args, stdout=errors, stderr=errors)
        peak_kib = 0
        def sample_rss():
            nonlocal peak_kib
            try:
                status = Path(f"/proc/{p.pid}/status").read_text()
            except FileNotFoundError:
                return
            match = re.search(r"(?m)^VmHWM:\s+(\d+) kB$", status)
            if match:
                peak_kib = max(peak_kib, int(match[1]))
        try:
            deadline = time.monotonic() + boot_seconds
            while time.monotonic() < deadline:
                need(p.poll() is None, f"guest {name} exited before observation")
                sample_rss()
                if serial.exists():
                    need(serial.stat().st_size <= 1024**2, f"guest {name} exceeded serial log bound")
                    # Require the complete line; a marker alone can arrive before its fields.
                    lines = serial.read_bytes().decode(errors="replace").split("\n")[:-1]
                    need(not any("P0-WAVE diagnostic failed line=" in line for line in lines), f"observer {name} failed; see {serial}")
                    matches = [line for line in lines if marker in line]
                    if matches:
                        evidence = matches[-1].rstrip("\r")
                        break
                time.sleep(0.25)
            else:
                raise RuntimeError(f"guest {name} timed out; see {serial}")
            if while_running:
                while_running()
            sample_rss()
            powerdown(qmp)
            need(p.wait(timeout=35) == 0, f"guest {name} did not stop cleanly")
            log = serial.read_text(errors="replace")
            need(re.search(r"Unmounted .*var-lib-p0\.mount.* /var/lib/p0\.", log) and "System Power Off" in log,
                 f"missing clean site unmount and shutdown evidence in {serial}")
        finally:
            if p.poll() is None:
                try:
                    powerdown(qmp)
                    p.wait(timeout=10)
                except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                    p.terminate()
                    try:
                        p.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=5)
            qmp.unlink(missing_ok=True)
            (w / (name + ".resources.json")).write_text(json.dumps({
                "guestMemoryMiB": memory_mib, "observedQemuPeakRssKiB": peak_kib,
            }) + "\n")
    print(evidence, flush=True)
    return evidence


def run(w, root, bundle, response):
    (w / "tmp").mkdir()
    os.environ["TMPDIR"] = str(w / "tmp")
    need(shutil.disk_usage(w).free >= 6 * 1024**3, "allow at least 6 GiB free on the disk-backed run volume")
    root_info = json.loads(call(["qemu-img", "info", "--output=json", "-f", "qcow2", root], capture=True))
    need("backing-filename" not in root_info, "root release QCOW2 must be standalone")
    root_hash = digest(root)
    print(f"release SHA-256: {root_hash}", flush=True)
    for path in (FIRMWARE / "OVMF_CODE_4M.fd", FIRMWARE / "OVMF_VARS_4M.fd", HERE / "tests/cold-site-probe.sh"):
        print(f"{digest(path)}  {path}", flush=True)

    provision = w / "provision"
    (provision / "inbox").mkdir(parents=True)
    site_uuid = str(uuid.uuid4())
    (provision / "site-id").write_text(site_uuid + "\n")
    for name in IMAGES:
        shutil.copyfile(bundle / name, provision / "inbox" / name)
    manifest = provision / "inbox/bundle.json"
    active = digest(manifest)
    sequence = json.loads(manifest.read_text())["sequence"]
    need(type(sequence) is int and sequence > 1, "use a signed update (sequence >1), not the seed")
    source = w / "source.raw"
    with source.open("xb") as disk:
        disk.truncate(1024**3)
    call(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "P0SITE", "-E",
          "root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0", "-d", provision, source])
    shutil.rmtree(provision)  # The restore gets no copy of the seed/update staging inputs.
    key = w / "age-identity.txt"
    wrong_key = w / "wrong-identity.txt"
    for path in (key, wrong_key):
        # age-keygen -o writes the private material only to the file; suppress its public summary.
        call(["age-keygen", "-o", path], capture=True)
    recipient = call(["age-keygen", "-y", key], capture=True).strip()
    archive = w / "site.age"
    target = w / "restored.raw"
    tool = HERE / "cold-site.py"
    backup = [tool, "backup", source, recipient, archive]

    def observe(disk, name, phase, while_running=None):
        line = boot(w, root, disk, name, f"P0-COLD {phase} ", phase, while_running)
        site_id, bundle_hash, seq, original, isolated, served = line.split(f"P0-COLD {phase} ", 1)[1].split(" ", 5)
        need((site_id, bundle_hash, seq, served) == (site_uuid, active, str(sequence), response),
             f"wrong restored identity, signed bundle, or HTTP response ({phase})")
        need(re.fullmatch(r"[0-9a-f]{64}", original), "missing original Valkey value digest")
        return original, isolated

    def reject_active():
        call(backup, failure="source is active")
        need(not archive.exists(), "active backup published a file")

    original, isolated = observe(source, "source", "source", reject_active)
    need(isolated == "absent", "source already contains the restore-only write")
    call(["e2fsck", "-fn", source])
    source_hash = digest(source)
    print(f"cold source SHA-256: {source_hash}", flush=True)
    call(backup)
    print(f"encrypted snapshot SHA-256: {digest(archive)}", flush=True)

    tampered = w / "tampered.age"
    shutil.copyfile(archive, tampered)
    with tampered.open("r+b") as f:
        f.seek(-1, os.SEEK_END)
        last = f.read(1)
        f.seek(-1, os.SEEK_END)
        f.write(bytes([last[0] ^ 1]))
    print(f"ciphertext with last byte XOR 1 SHA-256: {digest(tampered)}", flush=True)
    for ciphertext, identity in ((archive, wrong_key), (tampered, key)):
        before = set(w.iterdir())
        call([tool, "restore", ciphertext, identity, target], failure="age failed")
        need(before == set(w.iterdir()) and not target.exists(), "failed restore published a name")
    tampered.unlink()
    wrong_key.unlink()

    restore = [tool, "restore", archive, key, target]
    call(restore)
    a, b = source.stat(), target.stat()
    need((a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) and b.st_nlink == 1, "restored disk is not distinct")
    print(f"source dev/inode={a.st_dev}/{a.st_ino}; restored dev/inode={b.st_dev}/{b.st_ino}", flush=True)
    raw_info = call(["qemu-img", "info", "--output=json", "-f", "raw", target], capture=True)
    (w / "restored-info.json").write_text(raw_info)
    need("backing-filename" not in json.loads(raw_info) and digest(target) == source_hash,
         "restored pre-boot raw disk is not byte-exact and standalone")
    print(f"fresh restored disk SHA-256: {source_hash}", flush=True)
    call(restore, failure="output already exists")
    need(digest(target) == source_hash, "restore clobbered existing disk")
    call(["e2fsck", "-fn", target])

    boot(w, root, target, "restored-release", f"active sequence={sequence} manifest={active}")
    need(observe(target, "restored-observe", "observe") == (original, "absent"), "restored Valkey value mismatch")
    original_after, isolated = observe(target, "restored-write", "mutate")
    need(original_after == original and re.fullmatch(r"[0-9a-f]{64}", isolated) and isolated != original,
         "restore-only write not observed")
    need(observe(target, "restored-reboot", "reboot") == (original, isolated), "restore-only write lost on reboot")
    need(digest(source) == source_hash, "offline source changed after backing up/restored writes")
    need(digest(target) != source_hash and digest(root) == root_hash, "target did not diverge or root changed")
    print(f"source unchanged SHA-256: {source_hash}\npost-reboot restored SHA-256: {digest(target)}", flush=True)
    print("PASS: cold encrypted recovery, authenticated failures, same site and signed payload, isolated persistent write", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release_qcow2", type=Path)
    parser.add_argument("signed_update_bundle", type=Path, help="ABI 1 four-member bundle directory, already signed")
    parser.add_argument("expected_response", help="the expected graph response for the signed update")
    parser.add_argument("new_run_directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.release_qcow2.resolve(strict=True)
    bundle = args.signed_update_bundle.resolve(strict=True)
    w = args.new_run_directory.absolute()
    need(all("," not in str(path) for path in (root, w)), "do not use commas in QEMU paths")
    w.mkdir()  # Never reuse or mutate earlier evidence, including an existing empty directory.
    run(w, root, bundle, args.expected_response)


if __name__ == "__main__":
    main()

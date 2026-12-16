#!/usr/bin/env python3
"""Boot the canonical Caddy/Valkey QCOW2 offline and prove native cold recovery."""

import argparse
import json
import os
from pathlib import Path
import re
import resource

from ovmf_test import FIRMWARE, boot, call, digest, need

HERE = Path(__file__).resolve().parent
OBSERVER = HERE / "tests/canonical-pair-probe.sh"


def run(root, work):
    info = json.loads(call(["qemu-img", "info", "--output=json", "-f", "qcow2", root], capture=True))
    need("backing-filename" not in info and "data-file" not in info["format-specific"]["data"],
         "expected a standalone canonical QCOW2")
    root_hash = digest(root)
    print(f"root SHA-256: {root_hash}", flush=True)
    for path in (FIRMWARE / "OVMF_CODE_4M.fd", FIRMWARE / "OVMF_VARS_4M.fd", OBSERVER):
        print(f"{digest(path)}  {path}", flush=True)

    source = work / "source.raw"
    restored = work / "restored.raw"
    archive = work / "site.age"
    identity = work / "site-identity.txt"
    wrong_identity = work / "wrong-identity.txt"
    with source.open("xb") as disk:
        disk.truncate(1024**3)
    # No host-side inputs, images, site secrets or application data are seeded here.
    call(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "P0SITE", "-E",
          "root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0", source])
    for key in (identity, wrong_identity):
        call(["age-keygen", "-o", key], capture=True)
    recipient = call(["age-keygen", "-y", identity], capture=True).strip()
    tool = HERE / "cold-site.py"
    backup = [tool, "backup", source, recipient, archive]

    def observe(disk, phase, while_running=None):
        marker = f"P0-CANONICAL {phase} "
        line = boot(work, root, disk, phase, marker, phase, while_running=while_running,
                    observer=OBSERVER, boot_seconds=210)
        match = re.fullmatch(r"([0-9a-f]{64}) (absent|[0-9a-f]{64})", line.partition(marker)[2])
        need(match is not None, f"invalid witness for {phase}")
        return match.groups()

    def reject_live_backup():
        call(backup, failure="source is active")
        need(not archive.exists(), "live backup unexpectedly published an archive")

    original, isolated = observe(source, "source-write", reject_live_backup)
    need(isolated == "absent", "new site already has the restore-only key")
    need(observe(source, "source-reboot") == (original, "absent"), "original write did not survive reboot")
    call(["e2fsck", "-fn", source])
    source_hash = digest(source)
    pin = ['--expected-source-sha256', source_hash]
    call([*backup, *pin], timeout=300)
    print(f"cold source SHA-256: {source_hash}\nencrypted archive SHA-256: {digest(archive)}", flush=True)
    call([tool, "restore", archive, wrong_identity, restored], failure="age failed", timeout=300)
    need(not restored.exists(), "wrong identity published a restored site")
    call([tool, "restore", archive, identity, restored, *pin], timeout=300)
    need(not source.samefile(restored) and restored.stat().st_nlink == 1 and digest(restored) == source_hash,
         "restore is not an independent byte-exact site")
    call(["e2fsck", "-fn", restored])

    preserved, isolated = observe(restored, "restore-write")
    need(preserved == original and isolated not in {"absent", original}, "wrong restore write witnesses")
    need(observe(restored, "restore-reboot") == (original, isolated), "restore-only write did not survive reboot")
    call(["e2fsck", "-fn", restored])
    need(digest(source) == source_hash and digest(root) == root_hash, "offline source or root image changed")
    need(digest(restored) != source_hash, "restored disk did not diverge from its source")
    # Exercise refusal only on a third disposable disk. Never damage either write witness or
    # infer identity continuity from an ext4 UUID. Do not open the site ID or private input bytes.
    lost = work / "lost-id.raw"
    call([tool, "restore", archive, identity, lost, *pin], timeout=300)
    need(digest(lost) == source_hash and not lost.samefile(source), "not an independent test copy")
    call(["debugfs", "-w", "-R", "rm /site-id", lost])
    marker = "P0-IDENTITY-LOSS refused-original-missing"
    need(boot(work, root, lost, "lost-id", marker, "lost-id", observer=HERE / "tests/lost-site-id-probe.sh",
              observe_mount=True, serial_project=lambda s: marker if s.endswith(marker) else None) == marker,
         "release did not refuse the lost original site identity")
    call(["e2fsck", "-fn", lost]); need(digest(source) == source_hash and digest(root) == root_hash, "source or root changed")
    print("PASS: isolated canonical Caddy HTTP/admin and Valkey ACL/AOF; encrypted restore, persistent writes and original identity loss refusal",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", metavar="IMAGE", type=Path)
    parser.add_argument("run_dir", metavar="NEW_RUN_DIR", type=Path)
    args = parser.parse_args()
    root, work = args.image.resolve(strict=True), args.run_dir.resolve()
    if (not root.is_file() or not all(c not in str(path) for path in (root, work) for c in ",\n\r")
            or len(os.fsencode(work / "restore-reboot.sock")) >= 108):
        parser.error("expected a regular image and QEMU-safe paths (including QMP socket length)")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    work.mkdir(mode=0o700)
    run(root, work)


if __name__ == "__main__":
    main()

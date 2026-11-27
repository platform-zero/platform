#!/usr/bin/env python3
"""Boot, exercise and optionally restore a measured large OCI fixture."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import uuid

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE / "test-cold-recovery-ovmf.py"))
boot, call, digest, need = (common[key] for key in ("boot", "call", "digest", "need"))


def proof(work, root, bundle, cold, service, small):
    available = int(next(line for line in Path("/proc/meminfo").read_text().splitlines()
                         if line.startswith("MemAvailable:")).split()[1])
    need(available >= 7 * 1024**2, "require 7 GiB host available RAM for 3 GiB guest")
    need(shutil.disk_usage(work).free >= (4 if small else 20 if cold else 8) * 1024**3, "insufficient disk reserve")
    (work / "tmp").mkdir()
    os.environ["TMPDIR"] = str(work / "tmp")
    p = work / "provision"
    p.mkdir()
    site = work / "source.raw"
    site_id = str(uuid.uuid4())
    (p / "site-id").write_text(site_id + "\n")
    with site.open("xb") as out:
        out.truncate((2 if small else 6) * 1024**3)
    call(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "P0SITE", "-E",
          "root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0", "-d", p, site])
    shutil.rmtree(p)
    manifest = digest(bundle / "bundle.json")
    release = json.loads((bundle / "bundle.json").read_text())
    image = release["images"][service]
    need(image["archiveBytes"] == (bundle / f"{service}.oci").stat().st_size > 512 * 1024**2, "not the large measured artifact")
    print(f"host available={available} KiB; {service} archive {image['archiveBytes']} bytes; expanded {image['expandedBytes']} bytes", flush=True)
    root_hash = digest(root)
    if small:
        boot(work, root, site, "refused", "insufficient site disk for measured OCI import", memory_mib=3072)
        call(["e2fsck", "-fn", site])
        entries = call(["debugfs", "-R", "ls -p /", site], capture=True)
        need("/active/" not in entries and digest(root) == root_hash, "refused site admitted a release or changed its root")
        print("PASS: undersized site refused measured import with no active release", flush=True)
        return
    admission = f"active sequence={release['sequence']} manifest={manifest}"
    observer = work / "observer.sh"
    shutil.copyfile(HERE / f"tests/{service}-probe.sh", observer)
    boot(work, root, site, "initial", admission, memory_mib=3072)

    def observe(disk, phase):
        marker = f"P0-{service.upper()} {phase} "
        line = boot(work, root, disk, phase, marker, phase, observer=observer, memory_mib=3072)
        fields = line.split(marker, 1)[1].split()
        need(len(fields) == (4 if service == "jellyfin" else 3) and fields[:2] == [site_id, manifest],
             "unexpected site or release")
        return fields[2:]

    item = observe(site, "origin")
    need(observe(site, "retained") == item, "fixture state not retained")
    if cold:
        call(["e2fsck", "-fn", site])
        source_hash = digest(site)
        identity, archive, restored = (work / name for name in ("media.age-key", "site.age", "restored.raw"))
        call(["age-keygen", "-o", identity], capture=True)
        recipient = call(["age-keygen", "-y", identity], capture=True).strip()
        call([HERE / "cold-site.py", "backup", site, recipient, archive])
        call([HERE / "cold-site.py", "restore", archive, identity, restored])
        need(not site.samefile(restored) and digest(restored) == source_hash, "invalid cold restore")
        boot(work, root, restored, "restore-release", admission, memory_mib=3072)
        need(observe(restored, "restore") == item and digest(site) == source_hash, "restored fixture or source changed")
        call(["e2fsck", "-fn", restored])
        print(f"source SHA-256 unchanged {source_hash}", flush=True)
    need(digest(root) == root_hash, "release root changed")
    print(f"PASS: {service} authenticated fixture, anonymous denial, retained state and unchanged root", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "bundle", "work"):
        p.add_argument(name, type=Path)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--cold", action="store_true")
    mode.add_argument("--reject-small-site", action="store_true", help="exercise the 2 GiB disk preflight failure")
    p.add_argument("--service", choices=("jellyfin", "homeassistant"), default="jellyfin")
    a = p.parse_args()
    os.umask(0o077)
    a.work.mkdir()
    proof(a.work.absolute(), a.root.resolve(strict=True), a.bundle.resolve(strict=True), a.cold,
          a.service, a.reject_small_site)


if __name__ == "__main__":
    main()

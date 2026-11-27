#!/usr/bin/env python3
"""Apply signed waves 5/6 to a fresh stand-alone copy of an authenticated wave-4 site."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE / "test-cold-recovery-ovmf.py"))
boot, call, digest, need = (common[k] for k in ("boot", "call", "digest", "need"))


def run(work, root, archive, key, bundles):
    need(shutil.disk_usage(work).free >= 14 * 1024**3, "insufficient disk headroom for 12 GiB disposable site")
    available = int(next(line for line in Path("/proc/meminfo").read_text().splitlines()
                         if line.startswith("MemAvailable:")).split()[1])
    need(available >= 7 * 1024**2, "reserve at least 7 GiB host memory before starting the 3 GiB guest")
    print(f"available={available} KiB, 3072 MiB guest, 12 GiB standalone site", flush=True)
    archive_hash, root_hash = digest(archive), digest(root)
    site = work / "site.raw"
    call([HERE / "cold-site.py", "restore", archive, key, site])
    need(site.stat().st_size <= 12 * 1024**3, "source site too large")
    continue_site(work, root, site, bundles)
    need(digest(archive) == archive_hash and digest(root) == root_hash, "input archive or release root changed")
    print("PASS: existing wave 4 state retained through release-only wave 5 and 6 admission", flush=True)


def continue_site(work, root, site, bundles):
    # resize2fs requires a recorded fsck. Only the fresh disposable restored copy may be written.
    call(["e2fsck", "-fp", site])
    with site.open("r+b") as disk:
        disk.truncate(12 * 1024**3)
    call(["resize2fs", site])
    call(["e2fsck", "-fn", site])
    wave = []
    for sequence, bundle in enumerate(bundles, 4):
        manifest = json.loads((bundle / "bundle.json").read_text())
        need(manifest["sequence"] == sequence, "expected sequential waves from 4 through 6")
        wave.append((f"active sequence={sequence} manifest={digest(bundle / 'bundle.json')}",
                     ["bundle.json", "bundle.sig", *(name + ".oci" for name in manifest["images"])]))
    boot(work, root, site, "four", wave[0][0], memory_mib=3072)
    for i, name in ((1, "five"), (2, "six")):
        script = work / (name + ".debugfs")
        lines = [*(f"rm /inbox/{member}" for member in wave[i - 1][1]), "rmdir /inbox", "mkdir /inbox"]
        lines += [f'write "{bundles[i] / member}" /inbox/{member}' for member in wave[i][1]]
        script.write_text("\n".join(lines) + "\n")
        call(["debugfs", "-w", "-f", script, site])
        boot(work, root, site, name, wave[i][0], memory_mib=3072)
    scripts = [(HERE / "tests" / filename).read_text() for filename in (
        "appliance-wave-probe.sh", "mariadb-probe.sh", "searxng-probe.sh")]
    observer = work / "observer.sh"
    observer.write_text("#!/bin/bash\nset -e\n" + "\n".join(
        f"(\nset -- {phase}\n{script}\n)" for phase, script in zip(("continuation", "origin", "origin"), scripts)
    ) + "\n")
    boot(work, root, site, "suite", "P0-SEARCH origin ", "suite", observer=observer, memory_mib=3072)
    call(["e2fsck", "-fn", site])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "archive", "recovery_key", "work", "wave4", "wave5", "wave6"):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    os.umask(0o077)
    members = [path.resolve(strict=True) for path in (a.wave4, a.wave5, a.wave6)]
    need(not any(char in str(path) for path in members for char in '\n"'), "unsupported inbox path")
    a.work.mkdir()
    run(a.work.absolute(), a.root.resolve(strict=True), a.archive.resolve(strict=True),
        a.recovery_key.resolve(strict=True), members)


if __name__ == "__main__":
    main()

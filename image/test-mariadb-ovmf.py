#!/usr/bin/env python3
"""Opt-in MariaDB TLS/role/SQL proof and encrypted isolated restore (no NIC)."""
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


def proof(work, root, seed, site_gib, adjunct, update):
    need(shutil.disk_usage(work).free > (site_gib * 3 + 2) * 1024**3, "insufficient private disk reserve")
    available = int(next(line for line in Path("/proc/meminfo").read_text().splitlines()
                         if line.startswith("MemAvailable:")).split()[1])
    need(available >= 6 * 1024**2, "require at least 6 GiB host available RAM for fixed 2 GiB guest")
    print(f"host available={available} KiB site={site_gib} GiB", flush=True)
    root_hash = digest(root)
    need("backing-filename" not in json.loads(call(["qemu-img", "info", "--output=json", "-f", "qcow2", root], capture=True)),
         "release image must be standalone")
    (work / "tmp").mkdir()
    os.environ["TMPDIR"] = str(work / "tmp")
    probe = work / "probe.sh"
    if adjunct:
        maria, secondary = ((HERE / "tests" / (name + "-probe.sh")).read_text() for name in ("mariadb", adjunct))
        probe.write_text(f"#!/bin/bash\nset -e\n(\n{maria}\n)\n(\n{secondary}\n)\n")
    else:
        shutil.copyfile(HERE / "tests/mariadb-probe.sh", probe)
    site = work / "source.raw"
    provision = work / "provision"
    provision.mkdir()
    site_id = str(uuid.uuid4())
    (provision / "site-id").write_text(site_id + "\n")
    with site.open("xb") as file:
        file.truncate(site_gib * 1024**3)
    call(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "P0SITE", "-E",
          "root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0", "-d", provision, site])
    shutil.rmtree(provision)
    def identity(bundle):
        return (digest(bundle / "bundle.json"), json.loads((bundle / "bundle.json").read_text()))

    def marker(digest_, manifest_):
        return f"active sequence={manifest_['sequence']} manifest={digest_}"

    seed_digest, seed_manifest = identity(seed)
    boot(work, root, site, "initial", marker(seed_digest, seed_manifest))
    if update:
        manifest, candidate = identity(update)
        need(candidate["sequence"] > seed_manifest["sequence"], "update must increase the initial sequence")
        members = ["bundle.json", "bundle.sig", *(name + ".oci" for name in candidate["images"])]
        need(not any(c in str(update) for c in '\n"'), "unsupported inbox path")
        script = work / "inbox.debugfs"
        script.write_text("mkdir /inbox\n" + "".join(f'write "{update / name}" /inbox/{name}\n' for name in members))
        call(["debugfs", "-w", "-f", script, site])
        admission = marker(manifest, candidate)
        boot(work, root, site, "update", admission)
    else:
        manifest, admission = seed_digest, marker(seed_digest, seed_manifest)

    def observe(disk, phase):
        label = {None: "MARIA", "donetick": "DONETICK", "searxng": "SEARCH"}[adjunct]
        wait = f"P0-{label} {phase} "
        line = boot(work, root, disk, phase, wait, phase, observer=probe)
        secondary = None
        if adjunct:
            secondary = line.split(wait, 1)[1].split()
            lines = (work / f"{phase}.serial.log").read_text(errors="replace").splitlines()
            line = next(item for item in lines if f"P0-MARIA {phase} " in item)
            need(len(secondary) == (2 if adjunct == "donetick" else 1), "invalid adjunct witness")
        fields = line.split(f"P0-MARIA {phase} ", 1)[1].split()
        need(len(fields) == 5 and fields[:2] == [site_id, manifest], "wrong site ID or manifest")
        return fields[2:], secondary  # only a public CA fingerprint and witness digests

    original = observe(site, "origin")
    need(original[0][2] == "absent" and (adjunct != "donetick" or original[1][1] == "absent") and
         observe(site, "retained") == original, "original witnesses were not retained")
    call(["e2fsck", "-fn", site])
    source_hash = digest(site)
    identity, archive, restored = (work / name for name in ("restore.age-key", "site.age", "restored.raw"))
    call(["age-keygen", "-o", identity], capture=True)
    recipient = call(["age-keygen", "-y", identity], capture=True).strip()
    call([HERE / "cold-site.py", "backup", site, recipient, archive])
    call([HERE / "cold-site.py", "restore", archive, identity, restored])
    need(not site.samefile(restored) and digest(restored) == source_hash, "not a distinct identical restored site")
    boot(work, root, restored, "release", admission)
    need(observe(restored, "restore") == original, "restored CA or SQL witness differed")
    mutated = observe(restored, "mutate")
    adjunct_ok = mutated[1] == original[1] if adjunct != "donetick" else (
        mutated[1][0] == original[1][0] and mutated[1][1] != "absent")
    need(mutated[0][:2] == original[0][:2] and mutated[0][2] != "absent" and adjunct_ok and
         observe(restored, "reboot") == mutated, "isolated mutations did not survive restart")
    need(digest(site) == source_hash and digest(root) == root_hash, "source or root was modified by restore")
    print(f"source unchanged SHA-256 {source_hash}; root {root_hash}; archive {digest(archive)}", flush=True)
    print("PASS: MariaDB verified TLS, bounded roles, persistent SQL and encrypted isolated restore", flush=True)
    if adjunct == "donetick":
        print("PASS: DoneTick native actors, chore authorization and completion history survived isolated restore", flush=True)
    elif adjunct == "searxng":
        print("PASS: SearXNG authenticated local corpus filtering with denied anonymous and wrong-key requests", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("seed_bundle", type=Path)
    parser.add_argument("new_work_directory", type=Path)
    parser.add_argument("--site-gib", type=int, choices=range(2, 9), default=2)
    parser.add_argument("--adjunct", choices=("donetick", "searxng"), help="also exercise this selected local projection")
    parser.add_argument("--update", type=Path, help="admit this signed bundle from the offline inbox after the seed boot")
    args = parser.parse_args()
    os.umask(0o077)
    work = args.new_work_directory.absolute()
    root = args.root.resolve(strict=True)
    need(not any(char in str(p) for p in (work, root) for char in ',\n'), "unsupported QEMU path")
    work.mkdir()
    proof(work, root, args.seed_bundle.resolve(strict=True), args.site_gib, args.adjunct,
          args.update.resolve(strict=True) if args.update else None)


if __name__ == "__main__":
    main()

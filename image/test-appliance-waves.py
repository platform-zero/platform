#!/usr/bin/env python3
"""Opt-in OVMF tests of the checked-in progressive wave profiles on a fresh site."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import uuid

HERE = Path(__file__).resolve().parent
fixture = runpy.run_path(str(HERE / "test-cold-recovery-ovmf.py"))
boot, call, digest, need = (fixture[k] for k in ("boot", "call", "digest", "need"))


def waves(root, key, work, paths, cold):
    tool = HERE.parent / "runtime/build/install/p0-runtime/bin/p0-runtime"
    descriptor = work / "observer.sh"
    shutil.copyfile(HERE / "tests/appliance-wave-probe.sh", descriptor)
    site = work / "site.raw"
    (work / "tmp").mkdir()
    os.environ["TMPDIR"] = str(work / "tmp")
    site_gib = (2, 4, 6, 8)[len(paths) - 1]
    need(shutil.disk_usage(work).free >= (site_gib * (3 if cold else 1) + 2) * 1024**3, "insufficient private disk headroom")
    # Refuse to provision in swap pressure; guest limit is 2 GiB/2 vCPU.
    mem = Path("/proc/meminfo").read_text().splitlines()
    kb = int(next(line for line in mem if line.startswith("MemAvailable:")).split()[1])
    need(kb >= 6 * 1024**2, "reserve at least 6 GiB available memory before disposable boot")
    print(f"host MemAvailable={kb} KiB; fixed guest limit 2048 MiB, 2 vCPU, no NIC; site {site_gib} GiB", flush=True)
    root_hash = digest(root)
    info = json.loads(call(["qemu-img", "info", "--output=json", "-f", "qcow2", root], capture=True))
    need("backing-filename" not in info, "expected standalone release QCOW2")
    print(f"root SHA-256 {root_hash}; observer SHA-256 {digest(descriptor)}", flush=True)
    for path in paths:
        call([tool, "verify", path, key])
    provision = work / "provision"
    provision.mkdir()
    site_id = str(uuid.uuid4())
    (provision / "site-id").write_text(site_id + "\n")
    with site.open("xb") as file:
        file.truncate(site_gib * 1024**3)
    call(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "P0SITE", "-E",
          "root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0", "-d", provision, site])
    shutil.rmtree(provision)

    def observe(disk, name, phase, current, expected_sequence, expected_response, prior=None):
        line = boot(work, root, disk, name, f"P0-WAVE {phase} ", phase, observer=descriptor)
        fields = line.split(f"P0-WAVE {phase} ", 1)[1].split(" ", 4)
        need(fields[:3] == [site_id, str(expected_sequence), current] and fields[-1] == expected_response,
             "unexpected guest identity, sequence, bundle digest or graph response")
        witness = fields[3]
        need(len(witness) == 64 and (prior is None or prior == witness), "Valkey state mismatch")
        return witness

    previous = []
    witness = None
    for sequence, bundle in enumerate(paths, 1):
        manifest_file = bundle / "bundle.json"
        current = digest(manifest_file)
        manifest = json.loads(manifest_file.read_text())
        need(manifest["sequence"] == sequence, "use wave bundles in order with sequences starting at 1")
        caddy = manifest["files"]["Caddyfile"]
        expected_response = next(line.split('"')[1] for line in caddy.splitlines() if 'respond / "' in line)
        if sequence == 1:
            boot(work, root, site, "seed-release", f"active sequence=1 manifest={current}")
        else:
            members = ["bundle.json", "bundle.sig", *(f"{name}.oci" for name in manifest["images"])]
            operations = [*(f"rm /inbox/{name}" for name in previous)]
            if previous:
                operations += ["rmdir /inbox"]
            operations += ["mkdir /inbox", *(f'write "{bundle / name}" /inbox/{name}' for name in members)]
            script = work / f"wave{sequence}.debugfs"
            script.write_text("\n".join(operations) + "\n")
            call(["debugfs", "-w", "-f", script, site])
            previous = members
        witness = observe(site, f"wave{sequence}", f"w{sequence}", current, sequence, expected_response, witness)
    observe(site, "retained", "retained", current, sequence, expected_response, witness)
    if cold:
        call(["e2fsck", "-fn", site])
        source_hash = digest(site)
        identity, archive, restored = (work / name for name in ("disposable.age-key", "cold.age", "restored.raw"))
        call(["age-keygen", "-o", identity], capture=True)
        recipient = call(["age-keygen", "-y", identity], capture=True).strip()
        call([HERE / "cold-site.py", "backup", site, recipient, archive])
        print(f"archive SHA-256 {digest(archive)}", flush=True)
        call([HERE / "cold-site.py", "restore", archive, identity, restored])
        need(digest(restored) == source_hash and not site.samefile(restored), "cold restore differs before boot")
        observe(restored, "restored", "cold", current, sequence, expected_response, witness)
        need(digest(site) == source_hash, "source changed while restored site was booted")
        print(f"source unchanged SHA-256 {source_hash}; restored after boot SHA-256 {digest(restored)}", flush=True)
    need(digest(root) == root_hash, "release root changed")
    print("PASS: selected waves applied, protocol witnesses and retained state verified", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root_qcow2", type=Path)
    parser.add_argument("public_der", type=Path)
    parser.add_argument("new_work_directory", type=Path)
    parser.add_argument("bundle", nargs="+", type=Path)
    parser.add_argument("--cold", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    root = args.root_qcow2.resolve(strict=True)
    work = args.new_work_directory.absolute()
    bundles = [path.resolve(strict=True) for path in args.bundle]
    need(1 <= len(bundles) <= 4 and all(not any(c in str(p) for c in ',"\n') for p in (root, work, *bundles)),
         "invalid wave count or unsupported path characters")
    work.mkdir()
    waves(root, args.public_der.resolve(strict=True), work, bundles, args.cold)


if __name__ == "__main__":
    main()

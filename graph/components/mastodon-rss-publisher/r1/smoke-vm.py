#!/usr/bin/env python3
"""Probe the two exact OCI artifacts inside a canonical offline OVMF root.

The root must embed both archives and provision the two fragment volumes, but
must not autostart either workload. Use a fresh output directory for evidence.
"""
import argparse
import base64
from functools import partial
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / 'image'))
import ovmf_test
from ovmf_test import call, digest


def run(root, archive, work):
    os.umask(0o077)
    work.mkdir()
    disk = work / 'site.raw'
    with disk.open('xb') as f:
        f.truncate(2 * 1024**3)
    call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
          'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', disk])
    observer = work / 'observer.sh'
    kopia = HERE.parents[1] / 'kopia/r1'
    witness = '''#!/bin/bash
set -Eeuo pipefail
umask 077
trap 'printf "Canonical observer failed at line %s\\n" "$LINENO" >&2' ERR
install -d -m 0700 /run/p0-proof
'''
    for source, target in ((kopia / 'smoke.sh', 'kopia-smoke.sh'), (HERE / 'smoke.py', 'rss-smoke.py')):
        encoded = base64.b64encode(source.read_bytes()).decode()
        witness += f"printf '%s' '{encoded}' | base64 -d > /run/p0-proof/{target}\n"
    witness += f'''[[ $(sha256sum < /usr/share/p0/images/mastodon-rss-publisher.oci) == '{digest(archive)}  -' ]]
# Native import returns the immutable config ID; no registry or host engine is used.
image=$(podman pull --quiet oci-archive:/usr/share/p0/images/mastodon-rss-publisher.oci)
bash /run/p0-proof/kopia-smoke.sh "$image"
install -d -m 0700 -o 10000 -g 10000 /run/p0-proof/tls /run/p0-proof/rss-inputs
openssl req -x509 -newkey rsa:2048 -nodes -keyout /run/p0-proof/tls/tls.key -out /run/p0-proof/tls/tls.pem \\
    -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' >/dev/null 2>&1
mv /run/p0-proof/rss-smoke.py /run/p0-proof/tls/test.py
chown 10000:10000 /run/p0-proof/tls/*
podman run --rm --network=none --pull=never --read-only --cap-drop=all --security-opt=no-new-privileges \\
    --image-volume=ignore --memory=160m --pids-limit=128 \\
    -v /run/p0-proof/rss-inputs:/run/secrets:rw,rprivate -v /run/p0-proof/tls:/proof:ro,rprivate \\
    -v /var/lib/p0/volumes/mastodon-rss-state:/var/lib/p0-rss:rw,rprivate \\
    --entrypoint=/usr/local/bin/python3 "$image" -I /proof/test.py
printf 'P0-KOPIA-RSS PASS\\n'
'''
    observer.write_text(witness)
    print(f'canonical root SHA-256: {digest(root)}; RSS archive SHA-256: {digest(archive)}', flush=True)
    # Several independent image imports and Kopia operations may compete with other VM builds.
    diagnostics = ovmf_test.diagnostics
    try:
        ovmf_test.diagnostics = partial(diagnostics, seconds=180)
        ovmf_test.boot(work, root, disk, 'native', 'P0-KOPIA-RSS PASS', phase='native',
                       observer=observer, boot_seconds=300)
    finally:
        ovmf_test.diagnostics = diagnostics
    call(['e2fsck', '-fn', disk])


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('canonical_root', 'rss_archive', 'new_work_dir'):
        p.add_argument(name, type=Path)
    args = p.parse_args()
    run(args.canonical_root.resolve(strict=True), args.rss_archive.resolve(strict=True), args.new_work_dir.resolve())

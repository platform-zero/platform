#!/usr/bin/env python3
"""Exercise wave 8 admission and its two native custody flows on one release root."""
import argparse
import json
import os
from pathlib import Path
import re
import resource
import runpy
import secrets
import shutil
import signal
import socket
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
seed = runpy.run_path(str(HERE / 'test-appliance-seed.py'))
boot, call, digest, need = (seed[k] for k in ('boot', 'call', 'digest', 'need'))
bao = runpy.run_path(str(HERE / 'test-openbao-ovmf.py'))
GIB = 1024**3


def proof(work, root, bundle, older, key):
    manifest = digest(bundle / 'bundle.json')
    release = json.loads((bundle / 'bundle.json').read_text())
    expected = json.loads((HERE.parent / 'release/p0-appliance-wave8.json').read_text())['services']
    prior = json.loads((older / 'bundle.json').read_text())
    need(release['sequence'] == 8 and set(release['images']) == set(expected), 'expected signed wave 8')
    need(prior['sequence'] == 7 and set(prior['images']) | {'openbao', 'kopia'} == set(expected), 'expected wave 7 rollback input')
    tool = HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime'
    call([tool, 'verify', bundle, key])
    call([tool, 'verify', older, key])
    info = json.loads(call(['qemu-img', 'info', '--output=json', '-f', 'qcow2', root], capture=True))
    need('backing-filename' not in info, 'expected standalone release QCOW2')
    root_hash = digest(root)
    print(f'QCOW2 SHA-256 {root_hash}; seed manifest {manifest}; 14 daemons plus Kopia operator task', flush=True)
    admission = f'active sequence=8 manifest={manifest}'
    password = secrets.token_hex(32).encode()
    object_id = witness = None
    operate_bao = bao['custody_session']()

    def kopia(custody, origin):
        nonlocal object_id, witness
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(135)
            client.connect(str(custody))
            with client.makefile('rwb') as wire:
                need(wire.readline(32) == b'P0-KOPIA-TASK-WIRE\n', 'unexpected Kopia custody handshake')
                wire.write(password + b'\n' + (b'' if origin else object_id + b'\n'))
                wire.flush()
                if origin:
                    object_id, witness = wire.readline(102).strip(), wire.readline(66).strip()
                    need(re.fullmatch(b'[a-z0-9]{20,100}', object_id) and re.fullmatch(b'[a-f0-9]{64}', witness),
                         'expected Kopia snapshot object and witness digest')
                else:
                    need(wire.readline(66).strip() == witness, 'Kopia restored bytes differ')
                wire.write(b'DONE\n')
                wire.flush()
                need(wire.readline(16) == b'DONE\n', 'Kopia task did not acknowledge completion')
        print(f"Kopia {'snapshot' if origin else 'restored and wrong-key denied'} witness SHA-256 {witness.decode()}", flush=True)

    def observe(disk, action, origin):
        phase = 'origin' if origin else 'restore'
        name = f'{action}-{phase}'
        custody = work / f'{name}.custody'
        marker = 'P0-BAO-CUSTODY ready' if action == 'openbao' else 'P0-KOPIA-TASK ready'
        probe = HERE / 'tests' / ('openbao-probe.sh' if action == 'openbao' else 'kopia-task-probe.sh')
        operate = operate_bao if action == 'openbao' else kopia
        boot(work, root, disk, name, marker, phase, while_running=lambda: operate(custody, origin),
             observer=probe, custody=custody, memory_mib=4096, boot_seconds=180)

    with TemporaryDirectory(dir=work, prefix='scratch.') as temp:
        scratch = Path(temp)
        provision = scratch / 'provision'
        provision.mkdir()
        (provision / 'site-id').write_text(str(uuid.uuid4()) + '\n')
        shutil.copyfile(older / 'bundle.json', provision / 'proof-older.json')
        shutil.copyfile(older / 'bundle.sig', provision / 'proof-older.sig')
        source, archive, restored, identity = (scratch / f for f in ('source.raw', 'site.age', 'restored.raw', 'archive.key'))
        with source.open('xb') as fd:
            fd.truncate(12 * GIB)
        call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
              'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', provision, source])
        boot(work, root, source, 'seed-release', admission, memory_mib=4096, boot_seconds=270)
        observe(source, 'kopia', True)
        need('P0-SIGNING rejected unsigned update and signed sequence rollback' in (work / 'kopia-origin.serial.log').read_text(),
             'missing update boundary observations')
        observe(source, 'openbao', True)
        call(['e2fsck', '-fn', source])
        source_hash = digest(source)
        call(['age-keygen', '-o', identity], capture=True)
        recipient = call(['age-keygen', '-y', identity], capture=True).strip()
        seed['require_space'](work, 25)
        call([HERE / 'cold-site.py', 'backup', source, recipient, archive], timeout=600)
        print(f'archive SHA-256 {digest(archive)}', flush=True)
        seed['require_space'](work, 13)
        call([HERE / 'cold-site.py', 'restore', archive, identity, restored], timeout=600)
        need(not source.samefile(restored) and digest(restored) == source_hash, 'restore must be a distinct exact copy')
        boot(work, root, restored, 'restore-release', admission, memory_mib=4096)
        observe(restored, 'openbao', False)
        observe(restored, 'kopia', False)
        call(['e2fsck', '-fn', restored])
        need(digest(source) == source_hash and digest(root) == root_hash, 'source or root changed')
        print(f'unchanged source SHA-256 {source_hash}', flush=True)
    print('PASS: cumulative wave 8 direct seed, update denials, Bao and Kopia external custody and encrypted recovery', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'bundle', 'older_bundle', 'public_key', 'work'):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    root, work = a.root.resolve(strict=True), a.work.absolute()
    need(not any(c in str(p) for p in (root, work) for c in ',\n'), 'invalid QEMU path')
    seed['preflight'](work.parent, idle_swap_mib=512)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    work.mkdir()
    proof(work, root, a.bundle.resolve(strict=True), a.older_bundle.resolve(strict=True), a.public_key.resolve(strict=True))


if __name__ == '__main__':
    main()

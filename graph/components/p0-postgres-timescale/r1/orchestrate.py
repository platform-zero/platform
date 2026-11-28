#!/usr/bin/env python3
"""Stage exactly two sequential candidates via an operator's offline disposable worker console.

No transport, worker provisioning, registry, SSH or host container engine. The operator
must stop worker A before requesting B and must attest the workers' independent custody.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import time
import uuid

from acquire import RECIPE, require
from compare import WORKER_ID, compare, digest, load, unique_json

ROOT = RECIPE.parents[3]
WORKERS = ('worker-a', 'worker-b')
GATE_GIB = 16
IDLE_SWAP_MIB = 512


def ticket(worker, now, lock_hash):
    return {'schemaVersion': 1, 'worker': worker, 'issued': now, 'expires': now + 600,
            'nonce': str(uuid.uuid4()), 'lockSha256': lock_hash}


def validate_ticket(receipt, now, lock_hash):
    require(set(receipt) == {'schemaVersion', 'worker', 'issued', 'expires', 'nonce', 'lockSha256'}, 'invalid worker ticket fields')
    require(receipt['schemaVersion'] == 1 and receipt['worker'] in WORKERS and
            type(receipt['issued']) is int and type(receipt['expires']) is int and
            receipt['issued'] <= now <= receipt['expires'] == receipt['issued'] + 600 and
            str(uuid.UUID(receipt['nonce'])) == receipt['nonce'] and receipt['lockSha256'] == lock_hash,
            'invalid, stale or mismatched worker ticket')
    return receipt['worker']


def issue(worker, destination, previous, preflight, now=time.time):
    require(not os.path.lexists(destination), 'ticket destination already exists')
    require((worker == 'worker-b') == (previous is not None), 'worker B requires validated output from stopped worker A')
    if previous is not None:
        load(previous, 'worker-a')
    # Use exactly the existing appliance VM admission implementation and thresholds.
    preflight(destination.parent, idle_swap_mib=IDLE_SWAP_MIB, proof_gib=GATE_GIB)
    data = ticket(worker, int(now()), digest(RECIPE / 'inputs.lock.json'))
    with destination.open('x') as f:
        json.dump(data, f)
        f.write('\n')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    gate = sub.add_parser('preflight')
    gate.add_argument('workspace', type=Path)
    prepare = sub.add_parser('issue')
    prepare.add_argument('worker', choices=WORKERS)
    prepare.add_argument('ticket', type=Path)
    prepare.add_argument('--stopped-worker-a-output', type=Path)
    verify = sub.add_parser('validate-ticket')
    verify.add_argument('ticket', type=Path)
    results = sub.add_parser('compare')
    results.add_argument('worker_a_output', type=Path)
    results.add_argument('worker_b_output', type=Path)
    a = p.parse_args()
    os.umask(0o077)
    if a.cmd == 'validate-ticket':
        require(a.ticket.is_file() and not a.ticket.is_symlink() and a.ticket.stat().st_size < 4096, 'invalid ticket file')
        print(validate_ticket(unique_json(a.ticket.read_bytes()), int(time.time()), digest(RECIPE / 'inputs.lock.json')))
    elif a.cmd == 'compare':
        report = compare(load(a.worker_a_output, 'worker-a'), load(a.worker_b_output, 'worker-b'))
        print(json.dumps(report, indent=2))
        if not report['matchingImage']:
            raise SystemExit(1)
    else:
        preflight = runpy.run_path(str(ROOT / 'image/test-appliance-seed.py'))['preflight']
        if a.cmd == 'preflight':
            preflight(a.workspace, idle_swap_mib=IDLE_SWAP_MIB, proof_gib=GATE_GIB)
        else:
            issue(a.worker, a.ticket, a.stopped_worker_a_output, preflight)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from None
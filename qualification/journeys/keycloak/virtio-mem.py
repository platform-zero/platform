#!/usr/bin/python3
"""Prove grow-only virtio-mem on the disposable private Keycloak + Prometheus fixture."""
import argparse
from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import resource
import select
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from vm import fixture
from ovmf_test import digest
from virtio_mem import GIB, MIB, GrowOnly, Trial


@contextmanager
def browser(env):
    env = {k:v for k,v in env.items() if k not in ('PW_CASE_ROSTER', 'SSLKEYLOGFILE')}
    with subprocess.Popen(['node', HERE/'virtio-mem-browser.cjs'], env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0) as p:
        pending = b''

        def mark(expected, command=None):
            nonlocal pending
            if command:
                p.stdin.write(command+b'\n')
            deadline = time.monotonic() + 130
            for _ in range(16):
                while b'\n' not in pending:
                    left = deadline - time.monotonic()
                    if left <= 0 or not select.select([p.stdout], [], [], left)[0]:
                        raise RuntimeError('memory browser milestone timed out: '+expected)
                    block = os.read(p.stdout.fileno(), 512)
                    if not block or len(pending) + len(block) > 4096:
                        raise RuntimeError('memory browser did not reach: '+expected)
                    pending += block
                line, pending = pending.split(b'\n', 1)
                if line == b'MEM-BROWSER ' + expected.encode():
                    return
                if not line.startswith((b'console controls ', b'issuer controls ')):
                    raise RuntimeError('unknown memory browser milestone')
            raise RuntimeError('too many memory browser records')

        try:
            mark('baseline')
            yield mark
            if p.wait(timeout=20):
                raise RuntimeError('unclean memory browser exit')
        finally:
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=8)
                except subprocess.TimeoutExpired: p.kill();p.wait()


def verify(trial, env, record):
    policy = trial.policy
    start, target = trial.sizes()
    baseline = trial.sample()
    if start or target or not policy.base-256*MIB < baseline['totalKiB']*1024 <= policy.base:
        raise RuntimeError('did not boot with the unexpanded base RAM')
    if baseline['oomKills'] or baseline['swapUsedKiB']:
        raise RuntimeError('guest was already under unsafe boot pressure')
    record('baseline', **baseline, addedMiB=0)

    def check(s):
        if s['oomKills'] != baseline['oomKills'] or s['swapUsedKiB'] != baseline['swapUsedKiB']:
            raise RuntimeError('guest OOM or swap during pressure proof')
        return s

    def pressure(s):
        for _ in range(84):
            if s['availableKiB']*1024 < policy.low:
                return s
            s = check(trial.sample(b'P'))
            if s['action'] != 'held':
                raise RuntimeError('guest guard refused further pressure before low watermark')
        raise RuntimeError('could not reach the low watermark with bounded pressure')

    with browser(env) as ui:
        record('browser-baseline')
        s = check(trial.sample())
        decision,_,_ = trial.consider(s['availableKiB']*1024)
        if decision != 'healthy':
            raise RuntimeError('browser baseline did not leave the planned guest reserve')
        requested = 0
        try:
            while requested < policy.ceiling - policy.base:
                s = pressure(s)
                if requested == 0:
                    # Prove the refusal on the live VM using a stricter test-only
                    # reserve, never by pressuring or changing the host.
                    host_total = int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines()
                                          if line.startswith('MemTotal:'))) * 1024
                    blocked = Trial(replace(policy, reserve=host_total+GIB))
                    blocked.attach(trial.qmp, trial.wire)
                    decision,target,host = blocked.consider(s['availableKiB']*1024)
                    if (decision,target,trial.sizes()) != ('host-reserve',None,(0,0)):
                        raise RuntimeError('host reserve did not prevent a QMP growth request')
                    record('host-reserve-refused', hostAvailableMiB=host//MIB, addedMiB=0)
                requested_at = time.monotonic()
                decision,target,host = trial.consider(s['availableKiB']*1024)
                if decision != 'grow' or target is None or target <= requested:
                    raise RuntimeError('actual guest pressure did not admit growth: '+decision)
                record('growth-request', hostAvailableMiB=host//MIB, requestedMiB=target//MIB, **s)
                deadline = time.monotonic() + 25
                while time.monotonic() < deadline:
                    online, reported = trial.sizes()
                    after = check(trial.sample())
                    gain = (after['totalKiB']-baseline['totalKiB'])*1024
                    if online == reported == target and target-64*MIB <= gain <= target:
                        break
                    time.sleep(.2)
                else:
                    raise RuntimeError('virtio-mem target was not onlined by Debian')
                if after['availableKiB'] <= s['availableKiB']:
                    raise RuntimeError('growth did not relieve guest pressure')
                record('growth-online', addedMiB=online//MIB, onlineSeconds=round(time.monotonic()-requested_at,3), **after)
                ui('same-session',b'QUERY')
                record('browser-same-session', addedMiB=online//MIB)
                requested = target
                s = check(trial.sample())
            s = pressure(s)
            decision,target,_ = trial.consider(s['availableKiB']*1024)
            if (decision,target,trial.sizes()) != ('ceiling',None,(requested,requested)):
                raise RuntimeError('growth exceeded its configured ceiling')
            record('ceiling-refused', addedMiB=requested//MIB, **s)
        finally:
            released = check(trial.sample(b'R'))
            if released['action'] != 'released' or released['heldMiB']:
                raise RuntimeError('controlled guest pressure did not release')
        if trial.sizes() != (requested,requested):
            raise RuntimeError('grow-only profile unexpectedly shrank')
        record('pressure-released', addedMiB=requested//MIB, **released)
        ui('fresh-sso',b'FINISH')
        record('browser-fresh-sso-and-denial')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('new_run_dir', type=Path)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    root = args.image.resolve(strict=True)
    run = args.new_run_dir.resolve()
    if any(c in str(p) for p in (root,run) for c in ',\n\r'):
        parser.error('expected QEMU-safe image and run paths')
    if not re.fullmatch('[0-9a-f]{64}',args.sha256) or not root.is_file() or digest(root)!=args.sha256:
        parser.error('expected a SHA-256-pinned scoped image')
    info = json.loads(subprocess.check_output(['qemu-img','info','--output=json','-f','qcow2',root]))
    if 'backing-filename' in info or 'data-file' in info['format-specific']['data']:
        parser.error('scoped image must be standalone')
    run.mkdir(mode=0o700)
    policy = GrowOnly()
    with (run/'evidence.jsonl').open('x',buffering=1) as out:
        def record(event, **counts):
            row = dict(event=event,**counts)
            print(row,flush=True)
            out.write(json.dumps(row,sort_keys=True)+'\n')

        record('profile', imageSha256=args.sha256, baseMiB=policy.base//MIB, ceilingMiB=policy.ceiling//MIB,
               lowMiB=policy.low//MIB, stepMiB=policy.step//MIB, hostReserveMiB=policy.reserve//MIB)
        trial = Trial(policy)
        with fixture(root,run,'prometheus',memory_trial=trial) as env:
            verify(trial,env,record)
        record('shutdown-clean')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Keep three eligible stopped campaign generations per lane, in enrollment order.

Only campaign-created records in dedicated, private pools are eligible. Rotation
never imports failures. A separate reviewed discard can destroy (never resume)
an isolated negative attempt without a clean shutdown or settled initializer.
"""

import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import time
from types import SimpleNamespace
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from disposable_disks import KEEP, private
from assurance_storage import LOCK, approved, candidates, pools as campaign_pools, retired_diagnostic
from ovmf_test import digest, need
from site_recovery_test_support import (
    file_identity,
    fsck,
    private_file,
    private_read,
    record,
    recovery_recipient,
    sha,
    site_disk_uuid,
    sync_directory,
)

INDEX = '.p0-regression'
ROLES = ('clients', 'recovery', 'sibling', 'edge')
OS = 'os-disk/system.qcow2'


@contextmanager
def storage_lock(path):
    with os.fdopen(os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), 'r+b') as lock:
        st = os.fstat(lock.fileno())
        need(
            st.st_nlink == 1 and st.st_uid == os.getuid() and st.st_mode == stat.S_IFREG | 0o600,
            'unsafe campaign lock',
        )
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(os.path.samestat(st, path.lstat()), 'storage lock changed')
        yield


def paths(args, work, ok):
    """Derive the deletable subset. Never include a recovery source or archive."""
    role = work.name
    need(role in ROLES and work.parent.parent == args.archive, 'unexpected workspace')
    disks = {'os': (work / OS, args.domain if role == 'edge' else args.services)}
    if role == 'sibling':
        root = Path(json.loads(private_read(work / 'workplace.json'))['path'])
        need(root.parent == args.workplace_ssd, 'wrong Workplace pool')
        disks.update(
            site=(work / 'site.qcow2', args.baseline),
            restored=(root / 'restored.raw', None),
            restoredOS=(root / 'restored-os' / OS, args.workplace),
        )
    elif role == 'recovery':
        disks['site'] = (work / 'restored.raw', None)
    elif role == 'clients' and ok and not getattr(args, 'recovery_ssd', None):
        disks['site'] = (work / 'client.raw', None)
    else:
        site = Path(json.loads(private_read(work / 'site.json'))['path'])
        need(
            site.name == 'site.raw' and site.parent.parent == (args.archive if role == 'edge' else args.ssd),
            'unexpected site directory',
        )
        disks['site'] = (site, None)
    return disks


def generation(args, work, ok):
    """Bind names to verified last stops, not a later scan of current disks."""
    phase = {'clients': 'coordinated', 'recovery': 'returning', 'sibling': 'peer', 'edge': 'edge'}[work.name]
    stop = json.loads(private_read(work / (phase + '.shutdown')))
    intent = json.loads(private_read(work / 'intent.json'))
    need(
        stop['nonce'] == intent['nonce']
        and stop['phase'] == phase
        and stop['terminal'] == ('done' if ok else 'failed'),
        'invalid final shutdown',
    )
    disks = paths(args, work, ok)
    if work.name == 'sibling':
        peer = stop['workplace']
        cuts = dict(os=stop['os'], site=stop['site'], restored=peer['restored'], restoredOS=peer['restoredOS'])
    else:
        site = stop['disks']['site']
        if work.name == 'clients' and ok and not getattr(args, 'recovery_ssd', None):
            move = json.loads(private_read(work / 'relocation.json'))
            need(move['source'] == site and move['target']['sha256'] == site['sha256'], 'changed relocation')
            site = move['target']
        cuts = dict(os=stop['disks']['os'], site=site)
    need(disks.keys() == cuts.keys(), 'missing stopped artifact')
    return {path: cuts[key] for key, (path, _) in disks.items()}


def owned(path):
    private(path.parent)
    st = path.lstat()
    need(
        st.st_mode == stat.S_IFREG | 0o600
        and st.st_nlink == 1
        and st.st_uid == os.getuid()
        and not os.listxattr(path),
        'not an exclusive disposable disk',
    )
    return list(file_identity(path))


def checked(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    need(result.returncode == 0, 'offline retention check failed')
    return result.stdout


def listing(site, folder):
    # debugfs can exit zero on a missing directory and appends a blank line
    # to successful -p results. Require real dot entries, not merely exit 0.
    data = checked('debugfs', '-R', 'ls -p ' + folder, site)
    lines = data.rstrip(b'\n').splitlines()
    need(
        lines and all(row.startswith(b'/') and len(row.split(b'/')) == 8 and row.endswith(b'/') for row in lines),
        'unreadable site state',
    )
    names = {row.split(b'/')[5] for row in lines}
    need({b'.', b'..'} <= names, 'invalid directory evidence')
    return names - {b'', b'.', b'..'}


def settled(site):
    """Gate reuse and ordinary rotation, not the separate destroy-only review."""
    root = listing(site, '/')
    if not {b'site-id', b'initializers', b'commission.policy'} <= root or b'ca-database-cut' in root:
        return False
    jobs = listing(site, '/initializers')

    def jobs_with(suffix):
        return {name.removesuffix(suffix) for name in jobs if name.endswith(suffix)}

    claims = listing(site, '/ca-claims') if b'ca-claims' in root else set()
    return (
        bool(jobs_with(b'.started'))
        and jobs_with(b'.started') == jobs_with(b'.completed')
        and not any(name.endswith((b'.pending', b'.inflight', b'.enrolling')) for name in root | claims | jobs)
    )


def custody(args, work):
    peer = work.name == 'sibling'
    data = json.loads(private_read(work / ('workplace.json' if peer else 'site.json')))
    root = Path(data['path']) if peer else Path(data['path']).parent
    entry = (args.work_store if peer else args.store) / data['uuid']
    private(entry)
    private(root)
    binding = data['binding']
    need(
        binding['siteUuid'] == data['uuid']
        and recovery_recipient(entry / 'identity.agekey') == binding['recipient']
        and sha(binding['recipient'].encode()) == binding['recipientSha256']
        and private_read(entry / 'recipient.json')
        == private_read(root / 'recovery-binding.json')
        == record(binding)
        and private_read(entry / 'claim.json') == private_read(root / 'recovery-intent.json'),
        'changed original custody',
    )
    return data['uuid']


def enrolled(archive):
    folder = archive / INDEX
    private(folder)
    names = sorted(folder.iterdir())
    seen = set()
    for index, path in enumerate(names):
        need(path.name == f'{index:09d}.json', 'broken enrollment history')
        data = private_read(path)
        row = json.loads(data)
        work = Path(row['work'])
        need(
            record(row) == data
            and row['index'] == index
            and row['archive'] == list(file_identity(archive)[:2])
            and work.parent.parent == archive
            and work.name in ROLES,
            'invalid campaign enrollment',
        )
        private(work.parent)
        private(work)
        need(work not in seen and type(row['success']) is bool and row['disks'], 'duplicate or empty generation')
        seen.add(work)
        if os.path.lexists(work / 'retired.json'):
            need(private_read(work / 'retired.json') == record({'enrollment': sha(data)}), 'bad retirement record')
            continue
        yield row


def register(args, work, ok, evidence, disks):
    """Called only after the nonce, permission, events, shutdown and disk checks."""
    folder = args.archive / INDEX
    folder.mkdir(mode=0o700, exist_ok=True)
    private(folder)
    sync_directory(args.archive)
    index = len(list(folder.iterdir()))
    need(
        disks == generation(args, work, ok) and all(owned(p) == list(cut['identity']) for p, cut in disks.items()),
        'changed disk at enrollment',
    )
    retention = dict(
        index=index,
        archive=file_identity(args.archive)[:2],
        work=str(work),
        success=ok,
        evidence={str(p): pin for p, pin in evidence.items()},
        disks={str(k): v for k, v in disks.items()},
    )
    data = record(retention)
    need(len(data) <= 65536, 'oversize enrollment')
    private_file(folder / f'{index:09d}.json', data)
    return json.loads(data)


def matches_proof(path, pin):
    if os.path.lexists(path):
        return not path.is_symlink() and digest(path) == pin
    return retired_diagnostic(path, pin)


def eligible(rows):
    counts = dict.fromkeys(ROLES, 0)
    for row in reversed(rows):
        work = Path(row['work'])
        if os.path.lexists(work / 'hold') or os.path.lexists(work / 'retirement.pending'):
            continue
        need(
            all(owned(Path(name)) == cut['identity'] for name, cut in row['disks'].items()),
            'changed generation; inspect and hold before rotating',
        )
        need(all(matches_proof(Path(name), pin) for name, pin in row['evidence'].items()), 'changed enrollment proof')
        if row['success']:
            counts[work.name] += 1
            if counts[work.name] <= KEEP:
                continue
        yield row


def canonical_dependency(path):
    # Do not resolve an untrusted backing symlink onto another device.
    if '..' in path.parts:
        raise RuntimeError('noncanonical backing reference')
    if path.is_relative_to('/mnt'):
        approved(path)
    else:
        for component in (*reversed(path.parents), path):
            need(not component.is_symlink(), 'unsafe backing component')
    return path


def dependencies(pools, targets):
    # Scan the dedicated campaign pools only as a veto, never as enrollment.
    def error(exc):
        raise exc

    for pool in pools:
        private(pool)
        for folder, _, names in os.walk(pool, onerror=error):
            for name in names:
                p = Path(folder) / name
                if p.suffix != '.qcow2' or p in targets:
                    continue
                need(stat.S_ISREG(p.lstat().st_mode), 'unsafe image dependency')
                with p.open('rb') as f:
                    header = f.read(20)
                    need(len(header) == 20 and header[:4] == b'QFI\xfb', 'unknown image header')
                    offset, size = int.from_bytes(header[8:16]), int.from_bytes(header[16:20])
                    if size:
                        need(20 <= offset and size < 4096, 'unknown backing chain')
                        f.seek(offset)
                        raw = f.read(size)
                        need(
                            len(raw) == size
                            and b':' not in raw
                            and os.path.normpath(p.parent / os.fsdecode(raw)) not in {str(t) for t in targets}
                            and canonical_dependency(p.parent / os.fsdecode(raw)) not in targets,
                            'disk is a backing dependency',
                        )


def verify(row, archive, lock):
    work = Path(row['work'])
    contract = work.parent / 'contract.json'
    data = json.loads(private_read(contract))['contract']
    args = SimpleNamespace(**{k: Path(v) for k, v in data['paths'].items()})
    need(
        args.archive == archive
        and args.lock == lock
        and args.output == work.parent
        and data['acceptance'] is False
        and (row['success'] or work.name == 'clients'),
        'not a disposable generation',
    )
    need(
        all(
            Path(p).resolve(strict=True) == Path(p) and list(file_identity(Path(p))[:2]) == meta
            for p, meta in data['volumes'].items()
        ),
        'changed campaign storage or lock',
    )
    proof = {Path(k): v for k, v in row['evidence'].items()}
    need(
        {contract, work / 'intent.json', work / 'result.json'} <= proof.keys()
        and all(
            p.is_relative_to(work.parent) and matches_proof(p, pin) for p, pin in proof.items()
        ),
        'changed campaign evidence',
    )
    result = json.loads(private_read(work / 'result.json'))
    expected = data['lanes'][work.name] if row['success'] else []
    need(
        result['contract'] == proof[contract]
        and result['passed'] == expected
        and result['lane'] == work.name
        and result['nonce'] == json.loads(private_read(contract))['nonce']
        and result['evidence'],
        'contradictory generation',
    )
    uuid = custody(args, work)
    disks = dict(paths(args, work, row['success']).values())
    need(
        {str(k): v for k, v in generation(args, work, row['success']).items()} == row['disks'],
        'wrong artifact group',
    )
    for name, pin in result['evidence'].items():
        need(proof[work / name] == pin, 'changed shutdown evidence')
    for path, backing in disks.items():
        cut = row['disks'][str(path)]
        need(owned(path) == cut['identity'] and digest(path) == cut['sha256'], 'changed stopped disk')
        if backing is None:
            fsck(path)
            need(site_disk_uuid(path) == uuid, 'wrong filesystem')
            if work.name in ('edge', 'clients'):
                need(settled(path), 'unresolved operation')
        else:
            info = json.loads(checked('qemu-img', 'info', '-f', 'qcow2', '--output=json', path))
            need(
                info.get('backing-filename') == str(backing)
                and not info.get('snapshots')
                and 'data-file' not in info['format-specific']['data'],
                'changed backing chain',
            )
            checked('qemu-img', 'check', '-f', 'qcow2', path)
    dependencies(campaign_pools(args), disks)


def retire(row, *, discard=False, release=None):
    work = Path(row['work'])
    with ExitStack() as stack:
        stack.callback(signal.signal, signal.SIGIO, signal.signal(signal.SIGIO, signal.SIG_IGN))
        leases = {}
        for name, cut in row['disks'].items():
            path = Path(name)
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            leases[path] = fd
            need(
                owned(path) == cut['identity'] and os.path.samestat(os.fstat(fd), path.lstat()),
                'changed retirement target',
            )
        receipt = record(row if discard else {'enrollment': sha(record(row))})
        if discard:
            need(row['action'] == 'destroy-only' and row['hold'] == release, 'unreviewed failure disposition')
            need(len(receipt) <= 65536, 'oversize discard receipt')
        else:
            need(release is None, 'hold release requires failure review')
        need(hold_pin(work) == release, 'debug hold changed')
        pending = work / 'retirement.pending'
        private_file(pending, receipt)
        for path, fd in leases.items():
            need(
                hold_pin(work) == release
                and fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK
                and owned(path) == row['disks'][str(path)]['identity'],
                'lost retirement lease',
            )
            path.unlink()
            sync_directory(path.parent)
        if release is not None:
            need(hold_pin(work) == release and not os.path.lexists(work / 'hold.released'), 'changed hold')
            (work / 'hold').rename(work / 'hold.released')
        private_file(work / ('discarded.json' if discard else 'retired.json'), receipt)
        pending.unlink()
        sync_directory(work)


def hold_pin(work):
    path = work / 'hold'
    return sha(private_read(path)) if os.path.lexists(path) else None


def diagnostic_hold(work, fields):
    question, gap, inspection = (s.strip() for s in fields)
    need(all(0 < len(s) <= 512 for s in (question, gap, inspection)), 'incomplete diagnostic hold')
    now = int(time.time())
    private_file(work / 'hold', record(dict(
        kind='diagnostic', question=question, telemetryGap=gap, inspection=inspection,
        created=now, reviewBy=now + 72 * 3600,
    )))


def failure_evidence(work, phase, nonce):
    """Require affirmative negative evidence; absence of success is not failure."""
    serial = private_read(work / (phase + '.serial.log')).splitlines()
    need(b'P0-SIBLING passed' not in serial and b'P0_CA_DEVELOPMENT finished' not in serial,
         'successful peer evidence')
    ends = [s for s in serial if s.startswith(b'COORD END ')]
    timeout = work / 'timeout.json'
    if not ends and os.path.lexists(timeout):
        need(private_read(timeout) == private_read(work / 'intent.json'), 'foreign timeout')
        terminal = 'timeout'
    elif phase == 'coordinated':
        need(len(ends) == 1 and ends[0] in (b'COORD END failed', b'COORD END startup', b'COORD END fenced'),
             'missing or contradictory client failure')
        terminal = ends[0].split()[-1].decode()
    else:
        need(not ends and f'P0_COORD start {nonce} sibling'.encode() in serial
             and any(s.startswith(b'P0-SIBLING failed ') for s in serial), 'missing sibling failure')
        terminal = 'failed'
    shutdown = work / (phase + '.shutdown')
    if os.path.lexists(shutdown):
        stop = json.loads(private_read(shutdown))
        need(stop['phase'] == phase and stop['nonce'] == nonce and stop['terminal'] == terminal,
             'contradictory shutdown')
    return terminal


def failure_plan(archive, lock, work):
    """Destroy-only exception. Never import paths from a hold or a deletion list."""
    peer = work.name == 'sibling'
    need((peer or work.name == 'clients') and work.parent.parent == archive, 'not a disposable failure lane')
    private(work.parent)
    private(work)
    for name in ('retirement.pending', 'retired.json', 'discarded.json', 'hold.released', 'relocation.json'):
        need(not os.path.lexists(work / name), 'pending or completed disposition')
    contract = work.parent / 'contract.json'
    raw = private_read(contract)
    envelope = json.loads(raw)
    data, nonce = envelope['contract'], envelope['nonce']
    args = SimpleNamespace(**{k: Path(v) for k, v in data['paths'].items()})
    need(data['acceptance'] is False and data['mode'] == 'coordinated-development'
         and args.archive == archive and args.output == work.parent and args.lock == lock
         and re.fullmatch('[0-9a-f]{64}', nonce), 'not an isolated development campaign')
    pools = campaign_pools(args)
    for p in (*pools, args.store, args.work_store, lock):
        need(p.resolve(strict=True) == p and list(file_identity(p)[:2]) == data['volumes'][str(p)],
             'changed storage binding')
    intent = dict(nonce=nonce, lane=work.name, contract=sha(raw))
    need(private_read(work / 'intent.json') == record(intent), 'foreign lane intent')
    phase = 'peer' if peer else 'coordinated'
    boot = json.loads(private_read(work / (phase + '.intent')))
    need(boot['nonce'] == nonce and boot['phase'] == phase, 'foreign boot intent')
    terminal = failure_evidence(work, phase, nonce)
    result = work / 'result.json'
    if os.path.lexists(result):
        need(os.path.lexists(work / (phase + '.shutdown')), 'missing result shutdown')
        report = json.loads(private_read(result))
        need(all(report[k] == v for k, v in intent.items()) and report['passed'] == []
             and report['evidence'] and all(Path(k).name == k and digest(work / k) == v
                                             for k, v in report['evidence'].items()), 'contradictory result')
    disks = failure_disks(args, work, phase, boot)
    if os.path.lexists(archive / INDEX):
        for row in enrolled(archive):
            need(row['work'] != str(work) and not disks.keys() & row['disks'].keys(), 'use registered rotation')
    dependencies(pools, {Path(p) for p in disks})
    evidence = {}
    for p in sorted(work.iterdir()):
        if p.name in ('os-disk', 'hold') or str(p) in disks:
            continue
        owned(p)
        evidence[p.name] = digest(p)
    return dict(**intent, work=str(work), terminal=terminal, action='destroy-only',
                hold=hold_pin(work), evidence=evidence, disks=disks)


def failure_disks(args, work, phase, boot):
    """Match the disposable disk group to this lane's boot, never its backing images."""
    peer = phase == 'peer'
    command = json.loads(private_read(work / (phase + '.command.json')))
    network = [command[i + 1] for i, s in enumerate(command) if s in ('-nic', '-net', '-netdev')]
    if peer:
        marker = 'p0-ca-sibling'
        isolated = (len(network) == 2 and network[0] == 'none'
                    and re.fullmatch(r'socket,id=workplace,fd=\d+', network[1]))
    else:
        marker = 'p0-ca-disposable'
        isolated = network == ['none']
    need(isolated and any(s.endswith(':' + marker + '=<omitted>') for s in command),
         'unverified guest isolation')
    binding = json.loads(private_read(work / ('workplace.json' if peer else 'site.json')))
    path = Path(binding['path'])
    root = path if peer else path.parent
    need(root.parent == (args.workplace_ssd if peer else args.ssd) and re.fullmatch(r'ca43-[a-z0-9_]{8}', root.name)
         and (peer or path.name == 'site.raw') and re.fullmatch('[a-f0-9-]{36}', binding['uuid']),
         'unexpected synthetic site')
    private(root)
    site = root / ('work.raw' if peer else 'site.raw')
    system = work / OS
    overlays = {system: args.services}
    drive = work / 'site.qcow2' if peer else site
    for p in (system, drive):
        need(any(s.endswith(',file=' + str(p)) for s in command), 'disk absent from recorded launch')
    if peer:
        if 'identities' in boot:
            need(boot['identities'] == [owned(p)[:2] for p in (drive, system, site)], 'changed peer disks')
        need(not any(os.path.lexists(root / name) for name in ('restored.raw', 'restored-os', 'site.age')),
             'Workplace recovery requires separate review')
        overlays.update({work / 'site.qcow2': args.baseline, root / OS: args.workplace})
        need(boot['site'] == site_disk_uuid(args.baseline) and boot['payload'] == digest(root / 'grants.tar'),
             'foreign peer boot')
    else:
        need(boot['identities'] == [owned(p)[:2] for p in (site, system)] and boot['site'] == binding['uuid'],
             'changed client disks')
        stop = work / 'coordinated.shutdown'
        if os.path.lexists(stop):
            cuts = json.loads(private_read(stop))['disks']
            need(cuts['site']['identity'] == owned(site) and cuts['os']['identity'] == owned(system),
                 'changed stopped disks')
    disks = {str(p): dict(identity=owned(p)) for p in (site, *overlays)}
    need(site_disk_uuid(site) == custody(args, work), 'wrong synthetic filesystem')
    for p, base in overlays.items():
        info = json.loads(checked('qemu-img', 'info', '-f', 'qcow2', '--output=json', p))
        need(info.get('backing-filename') == str(base) and not info.get('snapshots')
             and 'data-file' not in info['format-specific']['data'], 'wrong failure backing chain')
    return disks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--lock', type=Path, required=True)
    parser.add_argument('--failure', type=Path, help='exact unregistered failed clients or sibling directory')
    parser.add_argument('--release-hold', metavar='REVIEWED_HOLD_SHA256')
    parser.add_argument('--confirm-isolated', action='store_true', help='synthetic only; no outside state or dependents')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--hold', nargs=3, metavar=('QUESTION', 'TELEMETRY_GAP', 'INSPECTION'))
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--diagnostics-plan', action='store_true', help='list eligible sealed diagnostic files only')
    mode.add_argument('--prune', metavar='REVIEWED_SHA256')
    args = parser.parse_args()
    os.umask(0o077)
    need(args.lock == LOCK, 'use the shared storage lock')
    approved(args.archive)
    if args.failure:
        approved(args.failure)
    private(args.archive)
    with storage_lock(args.lock):
        if args.diagnostics_plan:
            need(not (args.failure or args.release_hold or args.confirm_isolated), 'diagnostic review only')
            print(json.dumps({root.name: names for root, _, _, names, _ in candidates(args.archive)}, sort_keys=True))
            return
        if args.failure:
            row = failure_plan(args.archive, args.lock, args.failure)
            pin = sha(record(row))
            if args.plan:
                print(json.dumps(row, sort_keys=True, indent=2))
                if row['hold']:
                    try:
                        review = json.loads(private_read(args.failure / 'hold'))['reviewBy']
                        print('hold review UTC:', time.strftime('%Y-%m-%d %H:%M', time.gmtime(review)),
                              '(due)' if review <= time.time() else '')
                    except (ValueError, TypeError, KeyError, OverflowError):
                        print('legacy or unstructured hold: review required now')
                print('failure discard plan:', pin)
            elif args.hold:
                diagnostic_hold(args.failure, args.hold)
            else:
                need(args.confirm_isolated and args.prune == pin and args.release_hold == row['hold'],
                     'review isolation, failure plan and any hold before discard')
                retire(row, discard=True, release=args.release_hold)
            return
        need(not (args.release_hold or args.confirm_isolated or args.hold), 'requires --failure')
        rows = list(eligible(list(enrolled(args.archive))))
        pin = sha(record(rows))
        if args.plan:
            print(json.dumps(rows, sort_keys=True, indent=2))
            print('retirement plan:', pin)
            return
        need(pin == args.prune, 'retirement plan changed')
        for row in rows:
            verify(row, args.archive, args.lock)
        need(rows == list(eligible(list(enrolled(args.archive)))), 'eligible generations changed during checks')
        for row in rows:
            retire(row)


if __name__ == '__main__':
    main()

"""Two independent SATA SSDs and bounded diagnostic retention for development.

Run only under the campaign storage lock. No VM or recovery media are ever
selected by the evidence rotator. Existing, unindexed trees are not imported.
"""
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat

from disposable_disks import private
from site_recovery_test_support import (
    _block_device, file_identity, private_file, private_read, record, require,
    sha, sync_directory,
)

GIB = 1 << 30
INDEX = '.p0-iterations'
KEEP = 3
PHASES = {'clients': ('coordinated',), 'recovery': ('initial', 'returning'),
          'sibling': ('peer', 'workplace-install', 'workplace-restart'), 'edge': ('edge',)}


# Operator placement for this development host, not release appliance policy.
MOUNTS = {Path('/mnt/stack'): 'e8c43179-b130-4b13-8733-37287a604259',
          Path('/mnt/lab_debian'): '9607b965-c5b5-4c31-8554-2bb45bbffabf'}
LOCK = Path('/var/tmp/p0-assure165/ssd.lock')
ARCHIVE = Path('/mnt/stack/p0-qualification')


def approved(path, *, missing=False):
    """Reject foreign prefixes before resolving any untrusted path component."""
    mount = next((m for m in MOUNTS if path.is_relative_to(m)), None)
    require(mount is not None and '..' not in path.parts, 'outside approved SATA mounts')
    device = (Path('/dev/disk/by-uuid') / MOUNTS[mount]).stat().st_rdev
    require(stat.S_ISDIR(mount.lstat().st_mode) and mount.lstat().st_dev == device,
            'approved SSD not mounted')
    sata(mount)
    here = mount
    for part in path.relative_to(mount).parts:
        here /= part
        try:
            st = here.lstat()
        except FileNotFoundError:
            if missing and here == path:
                return
            raise
        require(not stat.S_ISLNK(st.st_mode) and st.st_dev == device, 'unsafe storage component')


def placement(args):
    require(args.lock == LOCK and args.archive == ARCHIVE,
            'use shared storage lock and single coordinated archive')
    for key, path in vars(args).items():
        if isinstance(path, Path) and key != 'lock':
            approved(path, missing=key == 'output')
    private(args.archive)
    for bundle in (args.bundle, args.domain_bundle):
        def fail(exc):
            raise exc
        for root, dirs, files in os.walk(bundle, onerror=fail):
            for name in dirs + files:
                p = Path(root) / name
                st = p.lstat()
                require(st.st_dev == bundle.stat().st_dev and (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)),
                        'foreign bundle entry')
    for template in (args.services, args.domain, args.workplace):
        # Read the header ourselves before invoking any image tool. Even a
        # valid private overlay can refer to a prohibited external device.
        require(stat.S_ISREG(template.lstat().st_mode), 'expected template file')
        with template.open('rb') as stream:
            header = stream.read(104)
        require(len(header) == 104 and header[:4] == b'QFI\xfb' and
                int.from_bytes(header[4:8]) in (2, 3) and not any(header[8:20]) and
                (header[7] == 2 or not int.from_bytes(header[72:80]) & 4), 'external or invalid template')
    # tempfile otherwise silently falls back to /tmp on a full filesystem.
    import tempfile
    tempfile.tempdir = str(args.archive)
    os.environ['TMPDIR'] = str(args.archive)


def pools(args):
    # Old retention contracts have three pools. Never migrate their identities.
    roots = (args.archive, args.ssd, args.workplace_ssd)
    return roots + ((args.recovery_ssd,) if getattr(args, 'recovery_ssd', None) else ())


def sata(path):
    block = _block_device(path)
    require(re.fullmatch(r'sd[a-z]+', block.name) and
            any(re.fullmatch('ata[0-9]+', part) for part in block.parts) and
            (block / 'queue/rotational').read_text().strip() == '0',
            'campaign needs a direct nonrotating SATA SSD, not NVMe or HDD')
    return block


def layout(args):
    roots = pools(args)
    require(len(roots) == 4, 'dedicated recovery source pool required')
    for p in roots:
        private(p)
    require(all(not a.is_relative_to(b) and not b.is_relative_to(a)
                for i, a in enumerate(roots) for b in roots[i+1:]), 'overlapping campaign pools')
    require(len({file_identity(p)[:2] for p in roots}) == 4, 'aliased campaign pools')
    primary, client, peer, source = map(sata, roots)
    require(primary == client and source == peer and primary != source,
            'archive and Services must be opposite Workplace and cold source')
    require(args.archive.stat().st_dev == args.ssd.stat().st_dev and
            args.workplace_ssd.stat().st_dev == args.recovery_ssd.stat().st_dev,
            'each SSD pair must share a capacity counter')
    for p in (args.services, args.domain, args.workplace, args.baseline, args.android):
        require(sata(p) in (primary, source), 'VM input outside the two SSDs')
    require(sata(args.baseline) == primary, 'Services baseline must be separate from Workplace')
    return primary, source


def budgets(site_mib):
    # Sequential phases: st_blocks from previous stops already reduce free space.
    # Do not assume any particular sparse/compressed size, or future retirement.
    site = site_mib << 20
    active = site + 18 * GIB
    return {'clients': [active, 0], 'recovery': [2 * site + 18 * GIB, active],
            'sibling': [active, (3 * 32 + 14) * GIB], 'edge': [active, 0]}


def admit(args, site_mib, phase=None):
    layout(args)
    table = budgets(site_mib)
    required = table[phase] if phase else list(map(max, zip(*table.values())))
    for root, amount in zip((args.archive, args.recovery_ssd), required, strict=True):
        require(shutil.disk_usage(root).free >= amount, 'insufficient SSD space before ' + (phase or 'campaign'))
    return dict(layout='two-sata-v1', mounts={str(k): v for k, v in MOUNTS.items()},
                phaseBytes=table, diagnosticsKeep=KEEP,
                rotation='sealed-iterations-v1', clientRelocation=False)


def diagnostic_names():
    yield 'host.flight.jsonl.gz'
    yield 'host.flight.complete'
    for lane, phases in PHASES.items():
        for phase in phases:
            for suffix in ('flight.jsonl.gz', 'flight.summary', 'mem', 'qemu.log', 'serial.log', 'console.log', 'command.json'):
                yield f'{lane}/{phase}.{suffix}'


def fingerprint(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
                and not st.st_mode & 0o077, 'non-private diagnostic')
        pin = list(file_identity(path))
        require(os.path.samestat(st, path.lstat()), 'replaced diagnostic')
        value = hashlib.file_digest(f, 'sha256').hexdigest()
        require(pin == list(file_identity(path)), 'diagnostic changed while sealing')
        return [pin, value]


def inventory(root):
    private(root)
    result = {}
    for name in diagnostic_names():
        path = root / name
        if not os.path.lexists(path.parent):
            continue
        private(path.parent)
        if os.path.lexists(path):
            result[name] = fingerprint(path)
    return result


def history(archive):
    private(archive)
    index = archive / INDEX
    sealed = {p.name for p in archive.iterdir() if not p.is_symlink() and p.is_dir()
              and os.path.lexists(p / 'diagnostics.json')}
    if not os.path.lexists(index):
        require(not sealed, 'missing diagnostic ledger')
        return []
    private(index)
    rows = []
    seen, nonces = set(), set()
    for n, path in enumerate(sorted(index.iterdir())):
        require(path.name == f'{n:09d}.json', 'broken diagnostic sequence')
        raw = private_read(path)
        row = json.loads(raw)
        name = row['name']
        require(record(row) == raw and row['index'] == n and row['previous'] == (rows[-1][1] if rows else None)
                and Path(name).name == name and name not in ('', '.', '..', INDEX) and name not in seen
                and row['archive'] == list(file_identity(archive)[:2]), 'foreign diagnostic sequence')
        require(re.fullmatch('[0-9a-f]{64}', row['nonce']) and row['nonce'] not in nonces, 'repeated iteration')
        nonces.add(row['nonce'])
        seen.add(name)
        root = archive / name
        private(root)
        envelope = private_read(root / 'contract.json')
        data = json.loads(envelope)
        require(sha(envelope) == row['contract'] and data['nonce'] == row['nonce']
                and data['contract']['mode'] == 'coordinated-development'
                and data['contract']['storage']['diagnosticsKeep'] == KEEP
                and data['contract']['paths']['output'] == str(root)
                and data['contract']['paths']['archive'] == str(archive)
                and data['contract']['acceptance'] is False
                and data['contract']['storage']['rotation'] == 'sealed-iterations-v1', 'changed diagnostic owner')
        rows.append((root, sha(raw)))
    require(sealed <= seen, 'truncated diagnostic sequence')
    return rows


def begin(archive, root, nonce, contract):
    require(root.parent == archive, 'foreign evidence root')
    index = archive / INDEX
    rows = history(archive)
    index.mkdir(mode=0o700, exist_ok=True)
    sync_directory(archive)
    require(all(json.loads(private_read(old / 'contract.json'))['nonce'] != nonce for old, _ in rows),
            'repeated iteration')
    row = dict(index=len(rows), previous=rows[-1][1] if rows else None, name=root.name,
               archive=file_identity(archive)[:2], nonce=nonce, contract=contract)
    private_file(index / f'{len(rows):09d}.json', record(row))
    require(history(archive)[-1] == (root, sha(record(row))), 'invalid new iteration')
    return sha(record(row))


def held(root):
    for path in (root, *(root / lane for lane in PHASES)):
        if os.path.lexists(path):
            private(path)
            if any(os.path.lexists(path / name) for name in ('hold', 'retirement.pending', 'discard.pending')):
                return True
    return False


@contextmanager
def iteration(campaign, root, original):
    archive = campaign.args.archive
    require(campaign.contract['storage']['diagnosticsKeep'] == KEEP, 'unreviewed retention policy')
    owner = begin(archive, root, campaign.nonce, original)
    try:
        yield
    except BaseException as exc:
        # Never replace the original failure with a secondary recorder fault.
        try:
            finish(archive, root, owner)
        except Exception:
            exc.add_note('diagnostic close failed; inspect the private iteration')
        raise
    else:
        finish(archive, root, owner)


def rotate(archive):
    previous = signal.signal(signal.SIGIO, signal.SIG_IGN)
    try:
        _rotate(archive)
    finally:
        signal.signal(signal.SIGIO, previous)


def candidates(archive):
    # Never follow paths from a deletion list. Match the complete current set
    # against its original seal. Missing seals are interrupted runs, not consent.
    for root, owner in history(archive)[:-KEEP]:
        seal = root / 'diagnostics.json'
        pending = root / 'diagnostics.pending'
        done = root / 'diagnostics.pruned'
        if os.path.lexists(done) or not os.path.lexists(seal) or held(root):
            continue
        require(not os.path.lexists(pending), 'interrupted diagnostic retirement; inspect')
        raw = private_read(seal)
        data = json.loads(raw)
        require(data['owner'] == owner and data['files'] == inventory(root), 'changed diagnostic set')
        # Only diagnostic files explicitly outside enrollment and failed-site
        # proof may expire. Never remove a receipt, image, key or recovery file.
        names = data['prunable']
        require(names == sorted(set(names)) and set(names) <= data['files'].keys(), 'invalid diagnostic subset')
        require(set(names) <= set(prunable(root, data['files'])), 'changed diagnostic protection')
        yield root, owner, raw, names, data['files']


def _rotate(archive):
    for root, owner, raw, names, files in candidates(archive):
        seal = root / 'diagnostics.json'
        pending = root / 'diagnostics.pending'
        done = root / 'diagnostics.pruned'
        with ExitStack() as stack:
            leases = {}
            for name in names:
                path = root / name
                fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
                stack.callback(os.close, fd)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
                leases[name] = fd
            require(not held(root) and private_read(seal) == raw, 'changed diagnostic protection')
            private_file(pending, record(dict(owner=owner, seal=sha(raw), count=len(names))))
            for name, fd in leases.items():
                path = root / name
                require(not held(root) and os.path.samestat(os.fstat(fd), path.lstat()) and
                        list(file_identity(path)) == files[name][0] and
                        fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK, 'lost diagnostic lease')
                path.unlink()
                sync_directory(path.parent)
            pending.rename(done)
            sync_directory(root)


def prunable(root, files):
    # A failed client or peer can need the launch command and projected serial
    # for a later destroy-only review. Preserve both unless enrollment or a
    # completed disposition already supplies independent attribution.
    permitted = set()
    for lane in PHASES:
        work = root / lane
        if not work.exists():
            continue
        private(work)
        if lane not in ('clients', 'sibling') or os.path.lexists(work / 'discarded.json'):
            permitted.add(lane)
        elif os.path.lexists(work / 'result.json'):
            result = json.loads(private_read(work / 'result.json'))
            if result.get('passed') and result.get('contract') == sha(private_read(root / 'contract.json')):
                permitted.add(lane)
    return sorted(n for n in files if n.split('/')[0] in permitted or
                  not n.endswith(('.command.json', '.serial.log', '.console.log')))


def retired_diagnostic(path, expected):
    """Accept only a matching completed rotation for supplemental enrollment logs.

    No substitution for a shutdown, result, intent, disk or custody witness.
    Failure-discard checks always require their original proof bytes.
    """
    root = path.parent.parent
    name = str(path.relative_to(root))
    if name not in diagnostic_names() or not name.endswith(('.mem', '.serial.log', '.console.log', '.command.json')):
        return False
    if os.path.lexists(path) or os.path.lexists(root / 'diagnostics.pending'):
        return False
    owner = dict(history(root.parent)[:-KEEP]).get(root)
    if owner is None:
        return False
    seal = private_read(root / 'diagnostics.json')
    data = json.loads(seal)
    receipt = dict(owner=owner, seal=sha(seal), count=len(data['prunable']))
    return (data['owner'] == owner and name in data['prunable'] and data['files'][name][1] == expected
            and private_read(root / 'diagnostics.pruned') == record(receipt))


def finish(archive, root, owner):
    files = inventory(root)
    private_file(root / 'diagnostics.json', record(dict(owner=owner, files=files, prunable=prunable(root, files))))
    rotate(archive)

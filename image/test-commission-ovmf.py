#!/usr/bin/env python3
"""Witness disposable, no-NIC OVMF commissioning on a new sparse P0SITE disk."""

import argparse
import base64
import fcntl
from functools import cache, partial
import json
import os
from pathlib import Path
import re
import resource
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import qbt_notice

from ovmf_test import boot, boot_observer, call, diagnostics, digest, filtered_console, need

OBSERVER = Path(__file__).resolve().parent / 'tests/commission-observer.sh'
CREDENTIAL = 'p0-commission-v1'
IDENTITY_QUERY = 'p0-keycloak-readback'
HISTORY_SCRIPT = 'p0-observability'
HISTORY_HELD = 'p0-observability-held'
HISTORY_ALLOWANCE = 110  # guest timeout 105s + 2s kill grace + final projection
HISTORY_PHASES = {'commissioned': 'fresh', 'reboot': 'reboot', 'restored': 'restored'}
QUERY = OBSERVER.parents[2] / 'compiler/src/test/resources/actors/keycloak-commission-readback.sql'
POLICY_PREFIX = b'P0-COMMISSION-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=accept-notice\n'
DISK_BYTES = 96 * 1024**3
# release/p0-canonical-full.json (schema 1), not the separate 119-unit
# FULLSSO13 journey profile. Keep the historical observer contracts explicit.
CANONICAL_UNITS = 118
WIKI_PROFILES = (CANONICAL_UNITS, 111, 115)
FULL_PROFILES = (*WIKI_PROFILES, 135)
DATABASE_INITIALIZERS = {f'p0v3-vm-{name}-db-init.service' for name in
                         ('donetick', 'grafana', 'recorder', 'jupyterhub', 'crowdsec', 'rss', 'corpus')}
MARK = 'P0-COMMISSION '
UUID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
PHASE = r'(?:unclaimed|commissioned|reboot|restored|standalone|report)'
NAME = r'[a-z][a-z0-9.-]{0,79}'
UNIT = r'(?:p0v3-vm-[a-z][a-z0-9-]{0,39}|p0-appliance|p0-site-prepare)\.service'
CLASS = r'(?:ready|completed|prior-completion|blocked|pending|failed|unavailable|inactive|incomplete|not-run)'
STATE = r'[a-z0-9-]{1,32}'
ROWS = re.compile(MARK + '(?:' + '|'.join((
    fr'mount ok {UUID}',
    r'selected(?: [0-9]{1,5}){3}',
    fr'observed {UNIT} failed',
    fr'progress {STATE} {STATE} [0-9]{{1,5}}',
    fr'unit {UNIT} {CLASS}(?: {STATE}){{6}} (?:-|[a-z-]{{1,20}}:[a-z-]{{1,20}}) {STATE}',
    r'executable caddy (?:without-filecap|requires-filecap|unresolved)',
    r'custody openbao (?:not-ready|unverified|uninitialized-sealed|initialized-sealed|initialized-unsealed)',
    r'custody rss (?:no-handoff|native-disabled|unverified)',
    r'valkey clocks-ms(?: [0-9]{1,13}){3}',
    r'valkey first-probe (?:deadline-before-entry|deadline-after-entry|native-probe-rejected|engine-or-exec-error) [0-9]{1,6}',
    r'native (?:valkey-acl|owner-db|issuer-https|anonymous-denial|bookstack-grant|wiki-serving|qbittorrent-session|erp-serving-cutover|portal-login-redirect) (?:verified|failed|not-ready)',
    fr'trace {UNIT} (?:erp-native-site-install|schema|mastodon-redis-bridge|erp-redis-bridge):[0-9]{{1,5}}',
    fr'reason {UNIT} (?:permission|authentication|readonly|absent|collision|tls|connection|dns|timeout|memory|configuration|uninitialized|uncertain|perf-event|async-io|cpu-affinity|rpk-config|cache-access|database|privilege|executable)',
    fr'file {NAME} (?:release|site|fresh-env|site-pki|site-render) (?:ok|missing|unsafe|retired)',
    r'check units (?:ready|incomplete)',
    r'check (?:inputs-directory|commissioning|site-id|kopia) (?:ok|unsafe|invalid|manual|not-selected)',
    fr'final {PHASE} (?:ready native-systemd|unclaimed site-is-unclaimed|timeout pending-jobs|'
    r'rejected (?:mount-error|manifest-error|observer-error|selection-mismatch|expected-unclaimed|not-ready|native-check-failed))',
)) + ')')
HISTORY_REJECT = re.compile(MARK + r'final (?:commissioned|reboot|restored) rejected prometheus-history-failed')
CONSOLE_PREFIX = re.compile(r'^\s*(?:\[\s*[0-9]+\.[0-9]+\]\s*)?(?:p0-cold-observer\[[0-9]+\]: )?')
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


@cache
def history_schema():
    return runpy.run_path(str(OBSERVER.with_name('qualify-observability-evidence.py')))


def project(line, *, history=None):
    """Drop everything except the observer's fixed schema; never write raw serial."""
    text = CONSOLE_PREFIX.sub('', ANSI.sub('', line), count=1)
    if history is not None:
        if HISTORY_REJECT.fullmatch(text):
            return text
        if text.startswith(history['PREFIX']):
            # Keep a fixed rejection sentinel, not the malformed payload. A malformed
            # row alongside a valid one must not disappear and turn into a pass.
            return history['project'](text) or history['PREFIX'] + 'invalid'
    return text if ROWS.fullmatch(text) else None


def public_policy(path):
    with path.open('rb') as stream:
        notice = stream.read(2049)
    need(len(notice) <= 2048, 'expected a short (at most 2048 bytes) disposable Planka notice')
    try:
        text = notice.decode('utf-8')
    except UnicodeDecodeError:
        raise RuntimeError('Planka notice must be UTF-8 plain text') from None
    need(text.strip() and all(c == '\n' or (c.isprintable() and c not in '<>') for c in text),
         'Planka notice must be nonempty plain text without markup or control characters')
    return POLICY_PREFIX + notice + (b'' if notice.endswith(b'\n') else b'\n')


def classified(rows, kind, index):
    values = [line.split() for line in rows if line.startswith(MARK + kind + ' ')]
    seen, repeated = {}, set()
    for row in values:
        name = row[2]
        if name in seen:
            # report_units deliberately repeats the two control rows once to tolerate a
            # torn console line. Never accept contradictory rows or duplicate graph data.
            need(kind == 'unit' and name in ('p0-site-prepare.service', 'p0-appliance.service') and
                 row == seen[name] and name not in repeated, f'duplicate {kind} evidence')
            repeated.add(name)
        seen[name] = row
    return {name: row[index] for name, row in seen.items()}


def initializer_continuity(units, count, phase):
    fresh = phase in ('commissioned', 'standalone')
    expected, forbidden = ('completed', 'prior-completion') if fresh else ('prior-completion', 'completed')
    return forbidden not in units.values() and sum(value == expected for value in units.values()) == count


def observe(args, root, output, disk, uuid, phase, policy=None, *, site_format='raw', fresh=None, reboot=None):
    # Unclaimed should finish promptly; leave time for firmware/initrd separately.
    seconds = min(120, args.seconds) if phase == 'unclaimed' else args.seconds
    marker = f'{MARK}final {phase} '
    credentials = {IDENTITY_QUERY: QUERY.read_bytes(), **({CREDENTIAL: policy} if policy is not None else {})}
    imports = (CREDENTIAL, IDENTITY_QUERY)
    words = (seconds, args.expect_units, 'no' if args.without_commission else 'yes')
    serial_project, allowance, history = project, 0, None
    stage = HISTORY_PHASES.get(phase) if args.prometheus_history else None
    if stage:
        history = history_schema()
        need((policy is not None and fresh is None and reboot is None) if stage == 'fresh' else
             (policy is None and isinstance(fresh, history['Evidence']) and fresh.phase == 'fresh' and
              ((stage == 'reboot' and reboot is None) or
               (stage == 'restored' and isinstance(reboot, history['Evidence']) and reboot.phase == 'reboot'
                and reboot.oracle == fresh.oracle and reboot.boot_id != fresh.boot_id))),
             'missing or inconsistent host-held Prometheus history custody')
        credentials[HISTORY_SCRIPT] = OBSERVER.with_name('qualify-observability.sh').read_bytes()
        imports += (HISTORY_SCRIPT,)
        if stage != 'fresh':
            credentials[HISTORY_HELD] = (fresh.oracle + '\n').encode('ascii')
            imports += (HISTORY_HELD,)
        words += ('prometheus-history',)
        serial_project, allowance = partial(project, history=history), HISTORY_ALLOWANCE
    evidence = boot(output, root, disk, phase, marker, phase, observer=OBSERVER,
                    os_phase={'commissioned':'install','reboot':'restart'}.get(phase),
                    memory_mib=args.memory_mib, cpus=args.cpus, boot_seconds=seconds + 120 + allowance,
                    shutdown_seconds=args.shutdown_seconds, observer_seconds=seconds + 90 + allowance,
                    independent=True, serial_project=serial_project, site_format=site_format, import_credentials=imports,
                    observer_args=words, public_credentials=credentials, observer_uart=True)
    rows = (output / f'{phase}.serial.log').read_text().splitlines()
    need([line for line in rows if line.startswith(MARK + 'mount ')] == [f'{MARK}mount ok {uuid}'],
         f'{phase}: missing or wrong P0SITE mount witness; see {output}')
    outcome = evidence.removeprefix(marker).split()[0]
    if outcome in ('ready', 'unclaimed'):
        plans = [line.split()[2:] for line in rows if line.startswith(MARK + 'selected ')]
        units = classified(rows, 'unit', 3)
        files = classified(rows, 'file', 4)
        need(len(plans) == 1 and int(plans[0][0]) == args.expect_units and len(files) == int(plans[0][2])
             and len(units) == args.expect_units + 2 and {'p0-site-prepare.service', 'p0-appliance.service'} <= units.keys(),
             f'{phase}: incomplete or mismatched evidence; see {output}')
        if outcome == 'ready':
            if args.expect_units == CANONICAL_UNITS:
                state = 'completed' if phase == 'commissioned' else 'prior-completion'
                need(int(plans[0][1]) == 59 and all(units.get(u) == state for u in DATABASE_INITIALIZERS),
                     f'{phase}: missing database initializer evidence')
            if args.expect_units in FULL_PROFILES or 'p0v3-vm-valkey.service' in units:
                need([row for row in rows if row.startswith(MARK + 'native valkey-acl ')] ==
                     [MARK + 'native valkey-acl verified'], f'{phase}: missing or inconsistent Valkey ACL evidence')
            need(MARK + 'check units ready' in rows and set(units.values()) <= {'ready', 'completed', 'prior-completion'}
                 and initializer_continuity(units, int(plans[0][1]), phase)
                 and set(files.values()) <= {'ok', 'retired'}
                 and (args.expect_units not in FULL_PROFILES or {MARK + 'check kopia manual', MARK + 'custody rss native-disabled', MARK + 'native owner-db verified',
                      MARK + 'native issuer-https verified', MARK + 'native anonymous-denial verified',
                      MARK + 'native qbittorrent-session verified', MARK + 'native erp-serving-cutover verified'} <= set(rows))
                 and (args.expect_units != 135 or {MARK + 'native bookstack-grant verified', MARK + 'native portal-login-redirect verified'} <= set(rows))
                 and (args.expect_units not in WIKI_PROFILES or (MARK + 'native wiki-serving verified' in rows and 'p0v3-vm-wikijs.service' in units)),
                 f'{phase}: inconsistent readiness evidence; see {output}')
        else:
            need(units['p0-site-prepare.service'] == 'failed' and MARK + 'check commissioning ok' in rows,
                 f'{phase}: missing native rejection evidence; see {output}')
    observed = None
    if stage:
        need(evidence == marker + 'ready native-systemd', f'{phase}: Prometheus history or readiness failed; see {output}')
        observed = history['readback'](rows, stage, fresh=fresh, reboot=reboot)
        finals = [i for i, line in enumerate(rows) if line.startswith(MARK + 'final ')]
        history_at = next(i for i, line in enumerate(rows) if line.startswith(history['PREFIX']))
        need(len(finals) == 1 and history_at < finals[0] and rows[finals[0]] == evidence,
             f'{phase}: unordered or duplicated final observation; see {output}')
    return outcome, observed


def run_checks(args, root, run, policy):
    root_before = root.stat()
    root_hash = digest(root) if args.cold_restore else None
    info = json.loads(call(['qemu-img', 'info', '--output=json', '-f', 'qcow2', root], capture=True))
    need('backing-filename' not in info and 'data-file' not in info['format-specific']['data'],
         'expected a standalone release QCOW2 (no backing image or external data file)')
    disk = run / 'site.raw'
    if args.report_only:
        data = disk.lstat()
        need(stat.S_ISREG(data.st_mode) and data.st_nlink == 1 and data.st_uid == os.getuid()
             and stat.S_IMODE(data.st_mode) == 0o600 and data.st_size == DISK_BYTES and not disk.samefile(root),
             'report requires the private site.raw created by this witness')
        output = Path(tempfile.mkdtemp(prefix='report-', dir=run))
    else:
        output = run
        with disk.open('xb') as stream:
            stream.truncate(DISK_BYTES)
        call(['/usr/sbin/mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E', 'root_owner=0:0,root_perms=0700', disk])
    uuid = call(['/usr/sbin/blkid', '-p', '-s', 'UUID', '-o', 'value', disk], capture=True).strip()
    need(re.fullmatch(UUID, uuid), 'invalid P0SITE UUID')
    fresh = reboot = None
    if args.report_only:
        need((run / 'site.uuid').read_text().strip() == uuid, 'report disk does not match this run')
        outcome, _ = observe(args, root, output, disk, uuid, 'report')
    else:
        (run / 'site.uuid').write_text(uuid + '\n')
        if args.without_commission:
            outcome, _ = observe(args, root, output, disk, uuid, 'standalone')
        else:
            first, _ = observe(args, root, output, disk, uuid, 'unclaimed')
            need(first == 'unclaimed', f'expected the release to report "site is unclaimed", got {first}; see {run}')
            outcome, fresh = observe(args, root, output, disk, uuid, 'commissioned', policy)
        if args.reboot:
            reboot_outcome, reboot = observe(args, root, output, disk, uuid, 'reboot', fresh=fresh)
            if reboot_outcome != 'ready':
                outcome = reboot_outcome
    call(['/usr/sbin/e2fsck', '-fn', disk], timeout=300)
    if args.cold_restore and outcome == 'ready':
        original = digest(disk)
        key, archive, restored = (output / n for n in ('test-age-key', 'site.age', 'restored.raw'))
        call(['age-keygen', '-o', key], capture=True)
        recipient = call(['age-keygen', '-y', key], capture=True).strip()
        tool = Path(__file__).with_name('cold-site.py')
        pin = ['--expected-source-sha256', original]
        call([tool, 'backup', disk, recipient, archive, *pin], timeout=7200)
        wrong_key = output / 'wrong-test-age-key'
        call(['age-keygen', '-o', wrong_key], capture=True)
        call([tool, 'restore', archive, wrong_key, restored], failure='age failed', timeout=300)
        need(not restored.exists(), 'wrong identity published a restored site')
        call([tool, 'restore', archive, key, restored, *pin, '--expected-site-uuid', uuid], timeout=7200)
        call([tool, 'restore', archive, key, restored], failure='output already exists', timeout=300)
        need(not disk.samefile(restored) and restored.stat().st_nlink == 1 and digest(restored) == original,
             'restore is not independent and byte-exact')
        outcome, _ = observe(args, root, output, restored, uuid, 'restored', fresh=fresh, reboot=reboot)
        call(['/usr/sbin/e2fsck', '-fn', restored], timeout=300)
        need(digest(disk) == original and digest(root) == root_hash, 'original disk or common image changed')
    root_after = root.stat()
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    need(all(getattr(root_before, key) == getattr(root_after, key) for key in fields), 'release image changed')
    need(outcome == 'ready', f'site did not reach readiness ({outcome}); evidence: {output}')
    print(f'PASS: {args.expect_units} selected systemd units; P0SITE UUID {uuid}; evidence: {output}', flush=True)
    if args.prometheus_history:
        print('PARTIAL: Prometheus self-scrape history matched on fresh, reboot and independent cold restore', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path, help='built standalone release QCOW2 (read-only)')
    parser.add_argument('run_dir', type=Path, help='new private run directory (existing with --report-only)')
    parser.add_argument('--planka-notice', type=Path, help='operator-provided public, disposable test notice, UTF-8')
    parser.add_argument('--accept-disposable-qbt-notice', action='store_true',
                        help='supply accept-notice only for this isolated disposable site; not human consent')
    parser.add_argument('--reboot', action='store_true', help='also observe a credential-free reboot, even if commissioning did not reach readiness')
    parser.add_argument('--cold-restore', action='store_true', help='after a ready and clean boot, back up the cold disk, independently restore it, boot it without policy and repeat the native checks')
    parser.add_argument('--prometheus-history', action='store_true',
                        help='require the partial Prometheus history check on a new full commissioning, reboot and cold restore')
    parser.add_argument('--report-only', action='store_true',
                        help='boot an existing run disk with a read-only observer, without policy injection (normal services still run)')
    parser.add_argument('--expect-units', type=int, default=CANONICAL_UNITS, help='exact selected service count (current full: 118; historical full: 111, 115 or 135)')
    parser.add_argument('--without-commission', action='store_true', help='only for smaller profiles that do not select a commissioning policy')
    parser.add_argument('--seconds', type=int, default=1800, help='guest observation budget per boot; unclaimed capped at 120s')
    parser.add_argument('--shutdown-seconds', type=int, default=180, help='ACPI shutdown budget per boot')
    parser.add_argument('--cpus', type=int, default=8)
    parser.add_argument('--memory-mib', type=int, default=32768)
    args = parser.parse_args()
    if not (1 <= args.cpus <= 8 and 0 < args.memory_mib <= 32768 and 1 <= args.seconds <= 86400
            and 1 <= args.shutdown_seconds <= 3600 and 1 <= args.expect_units <= 135):
        parser.error('out-of-range CPU, memory, time or unit count')
    if args.prometheus_history and (args.expect_units not in FULL_PROFILES or not args.reboot or not args.cold_restore
                                    or args.report_only or args.without_commission):
        parser.error('--prometheus-history requires a new full commissioning with --reboot and --cold-restore')
    if args.without_commission and args.expect_units in FULL_PROFILES:
        parser.error('full profile requires commissioning')
    if args.report_only and args.reboot:
        parser.error('--report-only already selects a single credential-free reboot')
    if args.report_only or args.without_commission:
        if args.planka_notice is not None or args.accept_disposable_qbt_notice:
            parser.error('cannot supply policy in a credential-free run')
    elif args.planka_notice is None or not (args.accept_disposable_qbt_notice or qbt_notice.saved()):
        parser.error('initial commissioning requires --planka-notice and a saved or explicit qBittorrent acknowledgement')
    try:
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        root, run = args.image.resolve(strict=True), args.run_dir.resolve()
        need(root.is_file() and all(c not in str(path) for path in (root, run) for c in ',\n\r'),
             'expected a regular release image and QEMU-safe paths')
        need(len(os.fsencode(run / 'report-XXXXXXXX/commissioned.sock')) < 108, 'run path too long for QMP socket')
        policy = public_policy(args.planka_notice) if args.planka_notice else None
        if not args.report_only:
            run.mkdir(mode=0o700)
        fd = os.open(run, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not args.report_only:
                os.fchmod(fd, 0o700)  # clear inherited setgid/ACL mask on the newly claimed directory
            meta = os.fstat(fd)
            need(meta.st_uid == os.getuid() and stat.S_IMODE(meta.st_mode) == 0o700, 'run directory must be owner-private')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run_checks(args, root, run, policy)
        finally:
            os.close(fd)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f'commission witness: {exc}', file=sys.stderr)
        return 1
    return 0


class WitnessTests(unittest.TestCase):
    """Host-only regression probes; no QEMU, image, or privileged operations."""

    def test_credential_routing(self):
        encoded = diagnostics('commissioned', OBSERVER, 90, independent=True, observer_args=(30, 135, 'yes'),
                              public_credentials={CREDENTIAL: POLICY_PREFIX + b'Disposable notice\n'},
                              import_credentials=(CREDENTIAL,))
        values = dict((item.partition(':')[2].partition('=')[0], base64.b64decode(item.split('=', 3)[-1]))
                      for item in encoded[1::2])
        self.assertEqual(values[CREDENTIAL], POLICY_PREFIX + b'Disposable notice\n')
        unit = values['systemd.extra-unit.p0-cold-observe.service']
        self.assertIn(b'After=var-lib-p0.mount\n', unit)
        self.assertNotIn(b'p0-site-prepare', unit)
        self.assertIn(b'ImportCredential=p0-commission-v1\n', unit)
        self.assertIn(b'commissioned 30 135 yes\n', unit)
        self.assertIn(b'StandardOutput=journal+console\n', unit)
        dedicated = diagnostics('unclaimed', OBSERVER, independent=True, observer_uart=True)
        unit = base64.b64decode(dedicated[1].split('=', 3)[-1])
        self.assertIn(b'After=var-lib-p0.mount\n', unit)
        self.assertIn(b'Environment=P0_OBSERVER_UART=1\nStandardOutput=null\nStandardError=null\n', unit)
        self.assertNotIn(':' + CREDENTIAL + '=', ''.join(diagnostics('report', OBSERVER, import_credentials=(CREDENTIAL,))))

    def test_large_public_observer_round_trip_and_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root/'test.sh'
            script.write_bytes(b'# padding\n'*2000 + b'printf "%s" "$1"\n')
            rows = diagnostics('sample', script)
            for item in rows[1::2]:
                name = item.partition(':')[2].partition('=')[0]
                (root/name).write_bytes(base64.b64decode(item.split('=',3)[-1],validate=True))
            def invoke():
                return subprocess.run(['/bin/bash',root/'p0-cold-script','sample'], capture_output=True,
                                      env={'CREDENTIALS_DIRECTORY':tmp,'TMPDIR':tmp}, timeout=10)
            self.assertEqual(invoke().stdout,b'sample')
            import gzip
            (root/'p0-cold-body').write_bytes(gzip.compress(b'echo unexpected'))
            result=invoke()
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,b'')
            with self.assertRaisesRegex(RuntimeError,'invalid test credential'):
                diagnostics('sample',script,public_credentials={'p0-cold-body': b'replace'})

    def test_duplicate_evidence_and_initializer_replay_cannot_count_as_ready(self):
        line = MARK + 'unit p0v3-vm-fake.service completed'
        with self.assertRaisesRegex(RuntimeError, 'duplicate'):
            classified([line, line], 'unit', 3)
        control = line.replace('p0v3-vm-fake', 'p0-appliance').replace('completed', 'ready')
        self.assertEqual(classified([control, control], 'unit', 3), {'p0-appliance.service': 'ready'})
        for bad in ([control, control, control], [control, control.replace('ready', 'failed')]):
            with self.assertRaisesRegex(RuntimeError, 'duplicate'):
                classified(bad, 'unit', 3)
        units = classified([line], 'unit', 3)
        self.assertTrue(initializer_continuity(units, 1, 'commissioned'))
        self.assertFalse(initializer_continuity(units, 0, 'commissioned'))
        self.assertFalse(initializer_continuity(units, 1, 'restored'))
        self.assertFalse(initializer_continuity({'a': 'prior-completion'}, 1, 'commissioned'))
        for phase in ('reboot', 'restored', 'report'):
            self.assertTrue(initializer_continuity({'a': 'prior-completion'}, 1, phase))
            self.assertFalse(initializer_continuity({'a': 'prior-completion', 'b': 'completed'}, 1, phase))

    def test_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            notice = Path(tmp) / 'notice.txt'
            notice.write_bytes(b'Disposable test notice')
            self.assertEqual(public_policy(notice), POLICY_PREFIX + b'Disposable test notice\n')
            for bad in (b'\x00secret', b'<b>markup</b>', b'\xff', b' '*2049):
                notice.write_bytes(bad)
                with self.assertRaises(RuntimeError):
                    public_policy(notice)

    def test_console(self):
        final = MARK + 'final commissioned rejected not-ready'
        unit = MARK + 'unit p0v3-vm-caddy.service blocked loaded inactive dead success 0 0 - dependency'
        self.assertEqual(project(f'\x1b[0m[    3.4012] p0-cold-observer[71]: {unit}'), unit)
        for row in ('valkey clocks-ms 12000 13000 13200', 'valkey first-probe deadline-before-entry 5',
                    'native valkey-acl verified'):
            self.assertEqual(project(MARK + row), MARK + row)
            self.assertIsNone(project(MARK + row + ' do-not-log'))
        self.assertIsNone(project(MARK + 'valkey first-probe native-stderr 1'))
        self.assertIsNone(project(unit + ' DATABASE_PASSWORD=do-not-log'))
        self.assertIsNone(project('application[88]: ' + final))
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as fake_serial:
            fake_serial.write(b'PASSWD=do-not-log\n' + b'x'*20000 + final.encode() + b'\n' +
                              (unit + '\r\n' + final + '\nUnmounted [0;1;39mvar-lib-p0.mount /var/lib/p0.\nSystem Power Off\n').encode())
            fake_serial.seek(0)

            class Process:
                stdout = fake_serial

                def wait(self, timeout):
                    return 0

            serial = Path(tmp) / 'serial.log'
            with patch('ovmf_test.powerdown') as acpi:
                self.assertEqual(filtered_console(Process(), 'qmp', serial, MARK + 'final ', 2, 2, project), final)
                acpi.assert_called_once_with('qmp')
            self.assertEqual(serial.read_text().splitlines(), [unit, final, 'P0-TRANSPORT site-unmounted',
                                                              'P0-TRANSPORT system-power-off'])

    def test_dedicated_observer_transport(self):
        uuid = '12345678-1234-abcd-1234-123456789abc'
        final = MARK + 'final unclaimed unclaimed site-is-unclaimed'
        rows = [MARK + 'mount ok ' + uuid, MARK + 'selected 1 0 305']
        rows += [f'{MARK}unit {name}.service {state} loaded inactive dead success 0 0 - dependency'
                 for name, state in (('p0-site-prepare', 'failed'), ('p0-appliance', 'blocked'),
                                     ('p0v3-vm-example', 'blocked'))]
        rows += [MARK + 'check commissioning ok']
        files = [f'{MARK}file sample-{i:03d} site missing' for i in range(305)]
        shutdown = 'Unmounted var-lib-p0.mount /var/lib/p0.\nSystem Power Off\n'
        bad_row = MARK + 'file missing/unsafe site ok DO-NOT-LOG'
        args = argparse.Namespace(seconds=5, expect_units=1, without_commission=False,
                                  prometheus_history=False, memory_mib=512, cpus=1, shutdown_seconds=1)
        spawn = subprocess.Popen
        for case, failure, acpi_calls in (
            ('ok', None, 1), ('console-file', 'incomplete or mismatched evidence', 1),
            ('duplicate', 'duplicate file evidence', 1), ('console-final', 'before observation', 0),
            ('torn', 'truncated observer frame', 0), ('observer-shutdown', 'missing clean shutdown', 1),
            ('qmp-fail', 'ACPI powerdown request failed', 1), ('nonzero', 'unclean QEMU shutdown', 0),
            ('boot-timeout', 'observer timed out', 0), ('shutdown-timeout', 'ACPI shutdown timed out', 1),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                observer_rows = rows + (files[:-1] if case == 'console-file' else files)
                if case == 'duplicate':
                    observer_rows.append(files[-1])
                body = '\n'.join([*observer_rows, bad_row, 'x' * 20000 + files[0]]) + '\n'
                end = '' if case in ('console-final', 'nonzero', 'boot-timeout') else final
                if case != 'torn' and end:
                    end += '\n'
                if case == 'observer-shutdown':
                    end += shutdown
                console_body = final + '\n' + files[-1] + '\nDO-NOT-LOG\n'
                processes, fds = [], []

                def fake_popen(cmd, **kwargs):
                    fd, = kwargs['pass_fds']
                    fds.append(fd)
                    self.assertIn(f'file,id=observer,path=/proc/self/fd/{fd}', cmd)
                    program = f'''\nimport os, time
fd = {fd}
body = {body.encode()!r}
for i in range(0, len(body), 527):
    os.write(fd, body[i:i+527])
    if i == 0: os.write(1, {console_body.encode()!r})
os.write(fd, {end.encode()!r})
os.write(1, {(shutdown if case != 'observer-shutdown' else '').encode()!r})
os.write(2, b'DO-NOT-LOG')
if {case.endswith('timeout')!r}: time.sleep(30)
raise SystemExit({int(case == 'nonzero')})
'''
                    p = spawn([sys.executable, '-c', program], **kwargs)
                    processes.append(p)
                    return p

                def boot_fixture(w, _root, _disk, name, marker, _phase, **kwargs):
                    self.assertTrue(kwargs['observer_uart'])
                    return boot_observer([], w / 'qmp.sock', w / f'{name}.serial.log',
                                         w / f'{name}.console.log', marker, 1, args.shutdown_seconds,
                                         kwargs['serial_project'])

                with (patch(__name__ + '.boot', side_effect=boot_fixture),
                      patch('ovmf_test.subprocess.Popen', side_effect=fake_popen),
                      patch('ovmf_test.powerdown', side_effect=ValueError('DO-NOT-LOG') if case == 'qmp-fail' else None) as acpi):
                    if failure:
                        with self.assertRaises(RuntimeError) as result:
                            observe(args, out / 'root', out, out / 'site', uuid, 'unclaimed')
                        self.assertIn(failure, str(result.exception))
                        self.assertNotIn('DO-NOT-LOG', str(result.exception))
                    else:
                        self.assertEqual(observe(args, out / 'root', out, out / 'site', uuid, 'unclaimed'),
                                         ('unclaimed', None))
                    self.assertEqual(acpi.call_count, acpi_calls)
                for p, fd in zip(processes, fds, strict=True):
                    self.assertIsNotNone(p.returncode)
                    self.assertTrue(p.stdout.closed)
                    with self.assertRaises(OSError):
                        os.fstat(fd)
                if case == 'ok':
                    self.assertEqual((out / 'unclaimed.serial.log').read_text().splitlines(), rows + files + [final])
                    self.assertEqual((out / 'unclaimed.console.log').read_text().splitlines(),
                                     ['P0-TRANSPORT site-unmounted', 'P0-TRANSPORT system-power-off'])
                self.assertTrue(all('DO-NOT-LOG' not in f.read_text() for f in out.iterdir()))

    def test_valkey_observer_requires_two_server_denials_and_exact_authenticated_pong(self):
        # A successful GET returning a string beginning NOPERM is not an error reply.
        with tempfile.TemporaryDirectory() as tmp:
            cli = Path(tmp) / 'valkey-cli'
            cli.write_text('''#!/bin/sh
[ "$1 $2 $3 $4" = '-e -h 127.0.0.1 --raw' ] || exit 9; shift 4
case "$*" in
    PING) [ -z "${REDISCLI_AUTH+x}" ] && [ "$CASE" != anonymous ] || { echo PONG; exit 0; }
        echo 'NOAUTH Authentication required.'; exit 1;;
    '--user health PING') [ "$REDISCLI_AUTH" = fixture ] || exit 9
        [ "$CASE" != wrong-pong ] || { echo 'DO NOT LOG'; exit 0; }; echo PONG; exit 0;;
    '--user health GET p0-readiness-never-written') echo 'NOPERM test denial'
        case "$CASE" in readable) exit 0;; multiline) echo 'DO NOT LOG';; esac; exit 1;;
esac
exit 9
''')
            cli.chmod(0o700)
            program = r'''
source "$1"; export CASE=$3 PATH="$2:$PATH" VALKEY_HEALTH_PASSWORD=fixture REDISCLI_AUTH=inherited
# Run only the exact observer command in the simulated container.
timeout() { [[ "$1 $2 $3" == '-k 1 20' ]] || return 9; shift 3; "$@"; }
podman() { [[ "$1 $2 $3" == '--remote=false exec p0v3-vm-valkey' ]] || return 9; shift 3; "$@"; }
verify_valkey_acl
'''
            for case in ('valid', 'anonymous', 'wrong-pong', 'readable', 'multiline'):
                observed = subprocess.run(['bash', '-c', program, 'test', OBSERVER, tmp, case], capture_output=True)
                self.assertEqual((observed.returncode, observed.stdout, observed.stderr),
                                 (int(case != 'valid'), b'', b''), case)

    def test_qbt_observer_requires_a_revocable_native_session(self):
        # A public dummy slot and fixed protocol transcripts exercise the observer, not the service.
        with tempfile.TemporaryDirectory() as tmp:
            slots = Path(tmp) / 'site-render/slots'; slots.mkdir(parents=True)
            (slots / 'qbt-native').write_bytes(bytes(range(32)))
            program = r'''
source "$1"; site=$2; response=$3
cookie=QBT_SID_8080=ABCDefghIJKLmnopQRSTuvwxYZ01+/23
edge_get() {
    [[ $1 == qbittorrent-native.p0.home.arpa && $4 == 'Authorization: Basic '* ]] || return 1
    case $3 in
        /api/v2/auth/login)
            [[ $5 == username=labowner\&password=* && ! -f $site/logout ]] || return 1
            printf 'HTTP/1.0 204 No Content\r\nSet-Cookie: %s; Secure; HttpOnly\r\n\r\n' "$cookie" ;;
        /api/v2/app/version)
            if [[ $4 == *"Cookie: $cookie" && ! -f $site/logout || $response == forwarded-basic ]]; then
                printf 'HTTP/1.0 200 OK\r\n\r\nv5.3.0'
            else printf 'HTTP/1.0 403 Forbidden\r\n\r\n'; fi ;;
        /api/v2/auth/logout)
            [[ $4 == *"Cookie: $cookie" && $# == 5 && -z $5 ]] || return 1
            [[ $response == replay ]] || touch "$site/logout"
            printf 'HTTP/1.0 200 OK\r\n\r\n' ;;
        *) return 1 ;;
    esac
}
verify_qbt
'''
            for case, expected in [('correct', 0), ('forwarded-basic', 1), ('replay', 1)]:
                (Path(tmp) / 'logout').unlink(missing_ok=True)
                observed = subprocess.run(['bash', '-c', program, 'bash', OBSERVER, tmp, case], capture_output=True)
                self.assertEqual((observed.returncode, observed.stdout, observed.stderr), (expected, b'', b''), case)

    def test_erp_observer_requires_verified_app_ping_and_sql_readback(self):
        # Check reporting plumbing only, not a native ERP witness. No private site input is opened.
        program = r'''
source "$1"; site=/fixture; scenario=$2
timeout() { shift; "$@"; }
openssl() {
    [[ " $* " == *' -servername erp -verify_hostname erp -verify_return_error -CAfile /fixture/inputs/erp-ca.pem '* ]] || return 1
    local first; IFS= read -r first; [[ $first == $'GET /api/method/ping HTTP/1.0\r' ]] || return 1
    while IFS= read -r _; do :; done
    [[ $scenario != bad-cert ]] || return 1
    if [[ $scenario == static ]]; then printf 'HTTP/1.0 200 OK\r\n\r\nready';
    else printf 'HTTP/1.0 200 OK\r\n\r\n{"message":"pong"}'; fi
}
podman() {
    case $1 in inspect) printf '127.0.0.1\n';;
        exec) [[ $2 == -i && $3 == p0v3-vm-backend && $scenario != bad-grant ]];;
        *) return 1;; esac
}
verify_erp
'''
        for case in ('valid', 'bad-cert', 'static', 'bad-grant'):
            observed = subprocess.run(['bash', '-c', program, 'bash', OBSERVER, case], capture_output=True)
            self.assertEqual((observed.returncode, observed.stdout, observed.stderr),
                             (int(case != 'valid'), b'', b''), case)

    def test_wiki_native_requires_exact_health_and_closed_setup(self):
        program = r'''
source "$1"; site=/fixture; scenario=$2
edge_get() {
    [[ $1 == wiki.p0.home.arpa && $2 == /fixture/volumes/caddy-data/caddy/pki/authorities/local/root.crt && $# == 3 ]] || return 1
    case $3 in
        /healthz|/_ready)
            [[ $scenario != bad-cert && $3 == "$expected" ]] || return 1
            printf 'HTTP/1.0 200 OK\r\n\r\n'
            if [[ $scenario == static ]]; then printf 'setup'
            elif [[ $3 == /_ready && $scenario != opposite || $3 == /healthz && $scenario == opposite ]]; then
                printf '{"status":"ready"}'
            else printf '{"ok":true}'; fi;;
        /finalize) if [[ $scenario == open ]]; then printf 'HTTP/1.0 200 OK'; else printf 'HTTP/1.0 403 Forbidden'; fi;;
        *) return 1;;
    esac
}
expected=$3
wiki_serving "$4"
'''
        v2 = 'wikijs-no-setup.js\twikijs\tRUNTIME\twikijs\trelease\n'
        v3 = 'wikijs-v3-index.ts\twikijs\tRUNTIME\twikijs,wikijs-init\trelease\n'
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp)/'inputs.tsv'
            for binding, endpoint in [(v2, '/healthz'), (v3, '/_ready'), (v2+v3, '/healthz'),
                                      (v3+v3, '/_ready'), ('', '/healthz'), (v3.replace('release','site'), '/_ready')]:
                inputs.write_text(binding)
                for scenario in ('ok', 'static', 'opposite', 'open', 'bad-cert'):
                    result = subprocess.run(['bash', '-c', program, 'bash', OBSERVER, scenario, endpoint, inputs], capture_output=True)
                    valid = scenario == 'ok' and binding in (v2, v3)
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (int(not valid), b'', b''))

    def test_portal_login_redirect_requires_private_pkce_issuer(self):
        program = r'''
source "$1"; site=/fixture
edge_get() { [[ $1 == portal.p0.home.arpa && $3 == / ]] || return 1; printf '%s' "$reply"; }
reply=$2; verify_portal_login_redirect
'''
        location = ('Location: https://auth.p0.home.arpa/realms/p0v3/protocol/openid-connect/auth?'
                    'client_id=p0v3-edge&response_type=code&code_challenge_method=S256&code_challenge=' + 'x'*43)
        good = 'HTTP/1.0 302 Found\r\n' + location + '\r\n\r\n'
        for response in [good, good.replace('auth.p0.home.arpa', 'wrong.example'), good.replace('S256','plain'),
                         good.replace('p0v3-edge','wrong'), good.replace('302','200'),
                         good.replace(location, location + '\r\n' + location), 'HTTP/1.0 302 Found\r\n\r\n'+location]:
            observed = subprocess.run(['bash','-c',program,'bash',OBSERVER,response], capture_output=True)
            self.assertEqual((observed.returncode, observed.stdout, observed.stderr), (int(response != good), b'', b''))

    def test_guest_systemd_projection(self):
        probed = subprocess.run(['bash', '-c', '''
source "$1"
u=p0v3-vm-sample.service
units=("$u")
timeout() { shift; "$@"; }
systemctl() {
    case $1 in
        show) printf '%s\\n' Result=success ExecMainCode=0 ExecMainStatus=0 Id="$u" LoadState=loaded ActiveState=inactive SubState=dead;;
        list-jobs) printf '93 %s start waiting\\n' "$u";;
    esac
}
journalctl() {
    printf '{"_PID":"1","JOB_RESULT":"dependency","UNIT":"%s","MESSAGE":"secret"}\\n' "$u"
}
snapshot
unit_class "$u"
unset 'pending[$u]'
job_results
unit_class "$u"
''', 'bash', OBSERVER], check=True, capture_output=True, text=True)
        self.assertEqual(probed.stdout.splitlines(), ['pending', 'blocked'])

    def test_guest_status_classes(self):
        result = subprocess.run(['bash', '-c', '''
source "$1"
u=p0v3-vm-sample.service
load[$u]=loaded; active[$u]=inactive; sub[$u]=dead; result[$u]=success
unit_class "$u"
job[$u]=dependency; unit_class "$u"
unset 'job[$u]'; pending[$u]=start:waiting; unit_class "$u"
unset 'pending[$u]'; active[$u]=failed; unit_class "$u"
phase=reboot; active[$u]=inactive; result[$u]=exec-condition; initializer[$u]=identity
receipt_valid() { return 1; }; unit_class "$u"
receipt_valid() { return 0; }; unit_class "$u"
phase=commissioned; active[$u]=active; sub[$u]=exited; result[$u]=success; code[$u]=1; status[$u]=0
unit_class "$u"
''', 'bash', OBSERVER], check=True, capture_output=True, text=True)
        self.assertEqual(result.stdout.splitlines(), ['inactive', 'blocked', 'pending', 'failed', 'not-run',
                                                      'prior-completion', 'completed'])


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        unittest.main(argv=[sys.argv[0]])
    else:
        sys.exit(main())

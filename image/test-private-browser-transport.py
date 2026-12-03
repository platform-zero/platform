#!/usr/bin/env python3
r"""Run a trusted local browser witness on a fresh disposable no-NIC P0SITE.

Example (all executable/input paths absolute):
  python3 image/test-private-browser-transport.py RELEASE.qcow2 NEW_RUN \
    --planka-notice NOTICE --browser /abs/chromium-elf \
    --accept-disposable-qbt-notice -- /usr/bin/python3 /abs/guest_keycloak_browser.py \
      --fixture /tmp/p0-keycloak --phase first-use --chromium /abs/chromium-elf \
      --chromium-sha256 SHA256 --playwright-module /abs/node_modules/playwright

The trusted runner starts in NEW_RUN (private) with no interfaces except lo.
P0_BROWSER_URL is https://auth.p0.home.arpa; P0_BROWSER_LOGIN is labowner.
P0_BROWSER_EXECUTABLE is the selected Chromium; the named runner also requires
its explicit ELF path and independent SHA-256. No proxy or TLS bypass.
P0_BROWSER_FIXTURE (/tmp/p0-keycloak) aliases NEW_RUN/keycloak. It contains
protected site.json, identity-ca.pem, initial.txt (exact owner-access format)
and a generated replacement.txt. Import only identity-ca.pem in a fresh
profile under the namespace's private tmpfs /tmp (not under the durable
fixture). initial.txt is removed after the run. Preserve intent/results
and restrict access to the remaining fixture; the runner can write the TOTP
shown by Chromium, not a server-side secret export. Runner stdout/stderr are
discarded. The legacy command mode checks exit status and clean shutdown only.

Optional lifecycle (no `--` command, existing disk, or resume option):
  python3 image/test-private-browser-transport.py RELEASE.qcow2 NEW_RUN \
    --planka-notice NOTICE --browser /abs/chromium-elf \
    --accept-disposable-qbt-notice --lifecycle --chromium-sha256 SHA256 \
    --playwright-module /abs/node_modules/playwright --recovery-store /abs/private-store

Runs only the pinned guest_keycloak_browser.py from this tree. Boots one new
P0SITE, reboots it without policy injection, then boots an independent,
byte-exact age restore without the original disk or any policy injection.
Use a short path on a private filesystem supporting write leases and O_TMPFILE,
with room for both the full-size archive and restored disk plus the source.
Keep the tree, run directory, Chromium and Playwright outside /tmp and /run,
which are hidden by private tmpfs mounts in the browser namespace.
The run contains disposable credentials and disk data; protect it. The recovery
identity is provisioned before boot in the separate owner-only recovery store. On failure retain intent and discard the site; never replay first-use.
Add --searxng to --lifecycle to also check the private SearXNG GROUP route
in each boot, after the unchanged Keycloak witness. Neither witness establishes
historical QClient binding or full-stack qualification.

Fresh first-use only: after a prolonged issuer wait, collect bounded, redacted
stage samples. On failure before the subject stage, show the last two accepted
samples and any guest issuer timeout on stderr. No new success output or raw
console files; use --no-issuer-trace to disable sampling.
"""

import argparse
import asyncio
from contextlib import AsyncExitStack, nullcontext, suppress
import hashlib
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import signal
import runpy
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
from ovmf_test import FIRMWARE, diagnostics, digest, powerdown

HOST = 'auth.p0.home.arpa'
PORT = 443
USER = 'labowner'
LOOP = '127.0.0.1'
GUEST = Path(__file__).resolve().parent / 'tests/private-browser-transport.sh'
HEADER = struct.Struct('!cII')
CHUNK = 16384
STREAMS = 24
DEFAULT_SITE_GIB = 96
FIXTURE_ALIAS = Path('/tmp/p0-keycloak')
UUID = rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
SUBJECT = rb'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n?'
PHASES = ('first-use', 'reboot', 'restore')
HANDOFF = {'legacy': b'H', 'first-use': b'I', 'reboot': b'V', 'restore': b'V'}
HEX = rb'[a-f0-9]{64}'
INIT_READY = b'P0-BROWSER native-initializers-settled'
RUNNER = GUEST.parents[2] / 'qualification/runners/guest_keycloak_browser.py'
ACCOUNT_UI = '--account-ui-readback'
RUNNER_SHA256 = '32f2c73b9bede98ba454ff6f787f02a801524ef472043a3c4bcca1356224b00a'
QBT_CASE = 'qbittorrent--workflow--web--browser'
QBT_ACTOR_SHA = '20835271402963e5fc919f06af938f5a817121df4e0a5db6dbe24d3e405cfb6d'
COLD_TOOL = GUEST.parents[1] / 'cold-site.py'
CREDENTIALS = ('replacement.txt', 'enrolled-totp.json')
SITE_INPUTS = ('site.json', 'identity-ca.pem')
SEARCH_PHASE = dict(zip(PHASES, ('install', 'reboot', 'restore')))
SEARCH_HOSTS = (HOST, 'keycloak-auth.p0.home.arpa', 'websearch.p0.home.arpa')
SEARCH_PIN_SECONDS = 140  # includes the guest's bounded TLS issuance wait
SEARCH_RUNNER = RUNNER.with_name('guest_searxng.py')
# Complete first-party executable closure (the Keycloak script, including its
# embedded Node driver, retains the standalone lifecycle pin above).
SEARCH_CODE = {
    'guest_owner_mail.py': '3cd8091436c11be328c83acd606fb0e4ea2bfce2e1dd8e825ad468aba35d2486',
    'guest_searxng.py': '1acaed12ea78255edf5791c51d49ee1248541133c72c42ecce421f7eb251b014',
    # Early admission uses the same transitive pin that Keycloak checks at runtime.
    'keykeeper-browser.py': '228092a50b25ac2868c3b38b8e581bcd30225a29654cd4b15a7c892f26de2045',
    'guest_https_relay.py': 'd5a5a3e626c897a8194fc3a0abbceab57df51ef984a71fe928da2ee008f9a7c1',
    'guest_searxng.cjs': '6b63730479f91bce6252105c2c036a2b911adebdff7cce21d7557f39ff9cd1ad',
    'guest_multi_origin.cjs': '0c5dfeedfaba2747adc1053b8ad24842b8df1331dd88de949770a63521bb86b7',
}


class TransportError(RuntimeError):
    pass


class MissingMediaTool(TransportError):
    """A named, fixed release readback executable could not be found."""


class InitializerSettlementTimeout(TransportError):
    """The required initializer marker was not observed by the end of the grace period."""


class ShutdownTimeout(TransportError):
    """A requested ACPI shutdown did not exit the VM before the outer deadline."""


def require(ok, stage):
    if not ok:
        raise TransportError(stage)


def quiet(argv, stage, *, capture=False, timeout=60, env=None):
    result = subprocess.run(list(map(str, argv)), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=timeout, env=env)
    require(result.returncode == 0, stage)
    return result.stdout


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_file(path, content):
    # The browser can irreversibly consume the initial password. Never hand it the
    # replacement unless both the bytes and the exclusive directory entry are durable.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    sync_directory(path.parent)


def private_read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1 and
                stat.S_IMODE(st.st_mode) in (0o400, 0o600) and 0 < st.st_size <= 65536,
                'unsafe fixture or witness record')
        data = f.read(65537)
        require(len(data) == st.st_size, 'fixture or witness record changed during read')
        return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def record(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def absent(path):
    return not os.path.lexists(path)


def handoff(payload, work, phase='legacy', policy_sha=None):
    first = phase in ('legacy', 'first-use')
    password = None
    if first:
        password, sep, payload = payload.partition(b'\n')
        require(sep and re.fullmatch(HEX, password), 'invalid disposable first-use handoff')
    if phase != 'legacy':
        # No initial password field is defined for reboot or restore.
        fields = payload.split(b'\n', 4)
        require(len(fields) == 5, 'invalid site identity or policy handoff')
        site_id, policy_hash, leaf, subject, ca = fields
        require(re.fullmatch(SUBJECT, site_id) and re.fullmatch(HEX, policy_hash) and
                policy_hash.decode('ascii') == policy_sha and re.fullmatch(HEX, leaf),
                'invalid site identity or policy handoff')
    else:
        subject, _, ca = payload.partition(b'\n')
    require(re.fullmatch(SUBJECT, subject) and len(ca) <= 8192 and re.fullmatch(CERT, ca),
            'invalid disposable identity handoff')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca.decode('ascii'))
    require(ctx.cert_store_stats() == {'x509': 1, 'crl': 0, 'x509_ca': 1}, 'handoff must contain one public CA')
    fixture = work / 'keycloak'
    site = {'schemaVersion': 1, 'disposable': True, 'ownerLogin': USER, 'ownerEmail': 'labowner@p0.invalid',
            'subject': subject.decode('ascii'), 'caSha256': sha(ca)}
    if phase != 'legacy':
        custody = record({'site': site, 'siteId': site_id.decode('ascii'), 'policySha256': policy_sha,
                          'leafDerSha256': leaf.decode('ascii')})
        oracle = work / 'site-custody.json'
        if first:
            private_file(oracle, custody)
        else:
            require(private_read(oracle) == custody and private_read(fixture / 'site.json') == record(site) and
                    private_read(fixture / 'identity-ca.pem') == ca and absent(fixture / 'initial.txt'),
                    'original policy, site, certificate or subject did not match')
    if first:
        fixture.mkdir(mode=0o700)
        fixture.chmod(0o700)
        sync_directory(fixture.parent)
        private_file(fixture / 'site.json', record(site))
        private_file(fixture / 'identity-ca.pem', ca)
        private_file(fixture / 'initial.txt', b'login=labowner\ninitial-password=' + password + b'\n')
        while (replacement := secrets.token_hex(32).encode()) == password:
            pass
        private_file(fixture / 'replacement.txt', replacement + b'\n')
    FIXTURE_ALIAS.mkdir(mode=0o700)
    quiet(['mount', '--bind', fixture, FIXTURE_ALIAS], 'cannot bind the short owner-private fixture path')


def runner_command(args, browser, phase):
    require(re.fullmatch(HEX, args.chromium_sha256.encode('ascii')), 'expected independent Chromium SHA-256')
    module = args.playwright_module
    require(module.is_absolute() and module.resolve(strict=True) == module and module.is_dir(),
            'expected a canonical local Playwright directory')
    require(RUNNER.is_file() and RUNNER.resolve(strict=True) == RUNNER and digest(RUNNER) == RUNNER_SHA256,
            'expected the pinned guest Keycloak browser runner')
    if getattr(args, 'grafana', False):
        require(phase in PHASES and not any(getattr(args,k,False) for k in
                ('prometheus','sogo','forgejo','seafile','ntfy','alertmanager','wikijs','searxng','account_ui_readback','private_owner_mail')) and
                all(re.fullmatch(r'[a-f0-9]{64}', v) for v in (args.grafana_policy_sha256,args.grafana_image_sha256)),
                'mixed Grafana authority')
        return ['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_grafana_supervisor.py')), SEARCH_PHASE[phase],
                str(args.run/'grafana'),args.grafana_policy_sha256,args.grafana_image_sha256,
                str(module),str(browser),args.chromium_sha256]
    if getattr(args, 'sogo', False):
        require(phase in PHASES and not any(getattr(args, k, False) for k in
                ('forgejo','seafile','ntfy','alertmanager','wikijs','searxng','account_ui_readback','private_owner_mail')) and
                re.fullmatch(r'[a-f0-9]{64}', args.sogo_policy_sha256), 'mixed SOGo authority')
        return ['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_sogo.py')), SEARCH_PHASE[phase],
                str(args.run/'sogo'),args.sogo_policy_sha256,str(module),str(browser),args.chromium_sha256]
    if getattr(args, 'forgejo', False):
        require(phase in PHASES and not any(getattr(args, k, False) for k in
                ('seafile','ntfy','alertmanager','wikijs','searxng','account_ui_readback','private_owner_mail')) and
                re.fullmatch(r'[a-f0-9]{64}', args.forgejo_policy_sha256), 'mixed Forgejo authority')
        return ['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_forgejo_worker.py')), '--v2-guest',
                SEARCH_PHASE[phase],str(args.run/'forgejo'),args.forgejo_policy_sha256,str(module),str(browser),args.chromium_sha256]
    if getattr(args, 'seafile', False):
        require(phase in PHASES and not any(getattr(args,k,False) for k in
                ('ntfy','alertmanager','wikijs','searxng','account_ui_readback','private_owner_mail')), 'mixed Seafile authority')
        require(re.fullmatch(rb'[0-9a-f]{64}', args.seafile_policy_sha256.encode()) and
                re.fullmatch(rb'[0-9a-f]{64}', args.seafile_image_sha256.encode()), 'missing V4 bindings')
        return ['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_seafile_host.py')),SEARCH_PHASE[phase],str(args.run/'seafile'),
                args.seafile_policy_sha256,args.seafile_image_sha256,str(module),str(browser),args.chromium_sha256]
    if getattr(args,'ntfy',False):
        require(phase in PHASES and not (getattr(args,'alertmanager',False) or args.wikijs or args.searxng or args.account_ui_readback or args.private_owner_mail),'mixed ntfy authority')
        require(re.fullmatch(r'[0-9a-f]{64}', args.ntfy_policy_sha256), 'missing original ntfy policy binding')
        return ['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_ntfy_host.py')),SEARCH_PHASE[phase],str(args.run/'ntfy'),args.ntfy_policy_sha256,args.route_pin]
    if getattr(args, 'alertmanager', False):
        require(phase in PHASES and not args.account_ui_readback and not args.searxng and not args.wikijs and not getattr(args,'ntfy',False) and not getattr(args,'private_owner_mail',False),'mixed Alertmanager case')
        return ['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_alertmanager_host.py')),SEARCH_PHASE[phase],str(args.run/'alertmanager'),args.alerts_policy_sha256,str(module),str(browser),args.chromium_sha256]
    if getattr(args, 'wikijs', False):
        require(phase in PHASES and not args.account_ui_readback and not args.searxng, 'mixed wiki case authorities')
        return ['/usr/bin/python3','-IB',str(RUNNER.with_name('wikijs-browser.py')),SEARCH_PHASE[phase],
                str(args.run/'wikijs'),sha(policy(args.planka_notice, wiki=True)),str(module),str(browser),args.chromium_sha256]
    return ['/usr/bin/python3', '-IB', str(RUNNER), '--fixture', str(FIXTURE_ALIAS), '--phase', phase,
            '--chromium', str(browser), '--chromium-sha256', args.chromium_sha256, '--playwright-module', str(module),
            *([ACCOUNT_UI] if getattr(args, 'account_ui_readback', False) else [])]


def witness_fresh(fixture, phase):
    require(all(absent(fixture / (phase + suffix)) for suffix in ('.intent.json', '.result.json', '.failure-stage')),
            'browser phase already attempted')


def checked_witness(work, phase, account_ui=False):
    fixture = work / 'keycloak'
    st = fixture.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700 and
            absent(fixture / 'initial.txt') and absent(fixture / (phase + '.failure-stage')),
            'unsafe fixture or failed browser phase')
    site = json.loads(private_read(work / 'site-custody.json'))['site']
    require(private_read(fixture / 'site.json') == record(site) and
            sha(private_read(fixture / 'identity-ca.pem')) == site['caSha256'], 'browser fixture identity changed')
    intent = {'schemaVersion': 1, 'phase': phase, 'issuer': f'https://{HOST}/realms/p0v3',
              **{k: site[k] for k in ('subject', 'ownerLogin', 'ownerEmail', 'caSha256')},
              **({'accountUiReadback': True} if account_ui else {})}
    expected = {'tlsSiteCa': True, 'credentialedUserinfo': True, 'anonymousUserinfoDenied': True,
                'anonymousLoginRequired': True}
    if account_ui:
        expected.update(ownerAccountUiRendered=True, anonymousAccountUiDenied=True)
    if phase == 'first-use':
        expected.update(requiredPasswordChange=True, nativeTotpEnrollment=True)
    else:
        expected.update(freshPasswordAndTotpSignIn=True)
    # Compare the named runner's canonical record bytes, not truthiness or merely exit status.
    raw = private_read(fixture / (phase + '.intent.json'))
    require(raw == record(intent), 'invalid named runner intent')
    result = {**intent, 'intentSha256': sha(raw), 'evidence': 'native-chromium', 'checks': expected}
    require(private_read(fixture / (phase + '.result.json')) == record(result), 'invalid named runner result')
    if phase == 'first-use':
        replacement, totp = (private_read(fixture / name) for name in CREDENTIALS)
        enrolled = json.loads(totp)
        require(re.fullmatch(HEX + rb'\n', replacement) and isinstance(enrolled, dict) and
                isinstance(enrolled.get('seed'), str) and re.fullmatch(r'[A-Z2-7]{16,128}', enrolled['seed']) and
                totp == record({'seed': enrolled['seed'], 'firstUseIntentSha256': sha(raw)}),
                'invalid first-use credential custody')


def fixture_fingerprints(work, phases):
    files = SITE_INPUTS + CREDENTIALS + tuple(phase + suffix for phase in phases
                                              for suffix in ('.intent.json', '.result.json'))
    return (sha(private_read(work / 'site-custody.json')),
            {name: sha(private_read(work / 'keycloak' / name)) for name in files})


def accept_search_pins(root, phase, op, sid, data, *, qbittorrent=False):
    fields = data.split(b'\n', 3)
    require(phase in PHASES and (op, sid) == (b'P', 0) and len(fields) == 4 and
            all(re.fullmatch(HEX, pin) for pin in fields[:3]) and
            len(fields[3]) <= 8192 and re.fullmatch(CERT, fields[3]), 'invalid SearXNG public pins frame')
    caddy_ca = fields[3]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.load_verify_locations(cadata=caddy_ca.decode('ascii'))
    except ssl.SSLError:
        raise TransportError('invalid SearXNG public CA') from None
    require(ctx.cert_store_stats() == {'x509': 1, 'crl': 0, 'x509_ca': 1}, 'expected one public Caddy CA')
    custody = json.loads(private_read(root / 'site-custody.json'))
    identity_ca = private_read(root / 'keycloak/identity-ca.pem')
    require(fields[0].decode() == custody['leafDerSha256'] and sha(identity_ca) == custody['site']['caSha256'],
            'SearXNG issuer disagrees with original handoff')
    hosts = (*SEARCH_HOSTS[:2], 'qbittorrent.p0.home.arpa') if qbittorrent else SEARCH_HOSTS
    endpoints = {host: {'authority': authority, 'caSha256': sha(ca), 'leafDerSha256': pin.decode()}
                 for host, authority, ca, pin in zip(hosts, ('identity', 'caddy', 'caddy'),
                                                     (identity_ca, caddy_ca, caddy_ca), fields)}
    projection = record({'schemaVersion': 1, 'siteId': custody['siteId'], 'policySha256': custody['policySha256'],
                         'subject': custody['site']['subject'], 'endpoints': endpoints})
    records = root / ('qbittorrent' if qbittorrent else 'searxng')
    if phase == 'first-use':
        records.mkdir(mode=0o700)
        records.chmod(0o700)
        private_file(records / 'caddy-ca.pem', caddy_ca)
        private_file(records / 'relay-origins.json', projection)
    else:
        st = records.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700 and
                private_read(records / 'caddy-ca.pem') == caddy_ca and
                private_read(records / 'relay-origins.json') == projection, 'original SearXNG public pins changed')
    witness_fresh(records, SEARCH_PHASE[phase])


def search_fingerprints(root, phases):
    records = root / 'searxng'
    phases = tuple(SEARCH_PHASE[p] for p in phases)
    require(all(absent(records / (p + '.failure-stage')) for p in phases), 'failed SearXNG phase')
    names = ['caddy-ca.pem', 'relay-origins.json']
    if phases:
        names += ['source-oracle.json'] + [p + ext for p in phases for ext in ('.intent.json', '.result.json')]
    return tuple(sha(private_read(records / name)) for name in names)


def admit_search_code():
    for path, expected in [(RUNNER, RUNNER_SHA256),
                           *((SEARCH_RUNNER.with_name(name), pin) for name, pin in SEARCH_CODE.items())]:
        require(path.is_file() and path.resolve(strict=True) == path and digest(path) == expected,
                'expected the pinned SearXNG runner closure and Keycloak helper')


def search_command(root, phase, native, operation):
    admit_search_code()
    native = native[:-1] if native[-1:] == [ACCOUNT_UI] else native
    require(phase in SEARCH_PHASE and len(native) == 13 and
            native[:7] == ['/usr/bin/python3', '-IB', str(RUNNER), '--fixture', str(FIXTURE_ALIAS), '--phase', phase] and
            native[7::2] == ['--chromium', '--chromium-sha256', '--playwright-module'],
            'expected the named Keycloak lifecycle command')
    return ['/usr/bin/python3', '-IB', str(SEARCH_RUNNER), operation, '--phase', SEARCH_PHASE[phase],
            '--records', str(root / 'searxng'), '--fixture', str(FIXTURE_ALIAS if operation == 'run' else root / 'keycloak'),
            '--keycloak-helper', str(RUNNER), '--keycloak-helper-sha256', RUNNER_SHA256, *native[7:]]


async def frame(reader):
    op, stream, size = HEADER.unpack(await reader.readexactly(HEADER.size))
    require(size <= CHUNK, 'oversized virtio frame')
    return op, stream, await reader.readexactly(size)


class Bridge:
    def __init__(self, rx, tx):
        self.rx, self.tx = rx, tx
        self.streams = {}
        self.tasks = set()
        self.next_id = 1
        self.failure = asyncio.get_running_loop().create_future()

    async def send(self, op, stream, payload=b''):
        # One synchronous write per frame; the shared writer preserves ordering.
        self.tx.write(HEADER.pack(op, stream, len(payload)) + payload)
        try:
            await asyncio.wait_for(self.tx.drain(), 5)
        except (OSError, TimeoutError):
            if not self.failure.done():
                self.failure.set_result(None)
            raise

    def accept(self, rx, tx, opening=b'O'):
        if len(self.tasks) >= STREAMS:
            tx.close()
            return
        task = asyncio.create_task(self.client(rx, tx, opening))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def client(self, rx, tx, opening=b'O'):
        sid = self.next_id
        self.next_id += 1
        done = asyncio.Event()
        self.streams[sid] = (tx, done)
        eof = False
        try:
            await self.send(opening, sid)
            while (data := await asyncio.wait_for(rx.read(CHUNK), 120)):
                await self.send(b'D', sid, data)
            await self.send(b'F', sid)
            await asyncio.wait_for(done.wait(), 120)
            eof = True
        except (OSError, TimeoutError):
            pass
        finally:
            live = self.streams.pop(sid, None)
            tx.close()
            if live is not None and not eof:
                with suppress(OSError, TimeoutError):
                    await self.send(b'R', sid)

    async def receive(self):
        while True:
            op, sid, data = await frame(self.rx)
            require(0 < sid < self.next_id and ((op == b'D' and data) or
                    (op in (b'F', b'R') and not data)), 'invalid virtio stream frame')
            if sid not in self.streams:  # late bytes crossing a reset
                continue
            tx, done = self.streams[sid]
            try:
                if op == b'R':
                    self.streams.pop(sid)
                    tx.close()
                    done.set()
                elif op == b'F':
                    require(not done.is_set(), 'duplicate guest half-close')
                    tx.write_eof()
                    done.set()
                else:
                    require(not done.is_set(), 'guest data after half-close')
                    tx.write(data)
                    await asyncio.wait_for(tx.drain(), 5)
            except (OSError, TimeoutError):
                # A client that hangs or closes only kills its own stream.
                self.streams.pop(sid, None)
                tx.close()
                done.set()
                await self.send(b'R', sid)

    async def close(self):
        tasks = list(self.tasks)
        self.streams.clear()  # no resets needed; the whole channel is closing
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.tx.close()
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(self.tx.wait_closed(), 5)


def namespace_setup(work, outer_net, mail=False):
    require(os.getuid() == 0 and os.readlink('/proc/self/ns/net') != outer_net and os.getpid() == 1,
            'refusing to set up a listener outside its private PID/network namespace')
    links = json.loads(quiet(['ip', '-j', 'link'], 'cannot inspect namespace links', capture=True))
    require([link['ifname'] for link in links] == ['lo'], 'unexpected link in browser namespace')
    quiet(['ip', 'link', 'set', 'lo', 'up'], 'cannot enable private loopback')
    # Non-root runner, with no ambient capabilities, can connect to loopback:443.
    Path('/proc/sys/net/ipv4/ip_unprivileged_port_start').write_text('443\n')
    mail_alias = ' mail' if mail else ''
    private_file(work / 'hosts', f'127.0.0.1 localhost {HOST}{mail_alias}\n::1 localhost\n'.encode())
    private_file(work / 'nsswitch', b'passwd: files\ngroup: files\nhosts: files\n')
    for source, target in (('hosts', '/etc/hosts'), ('nsswitch', '/etc/nsswitch.conf')):
        quiet(['mount', '--bind', work / source, target], 'cannot install private name resolution')
        quiet(['mount', '-o', 'remount,bind,ro', target], 'cannot protect private name resolution')
    # Chromium's process-singleton UNIX socket cannot use the long work path.
    # Its short /tmp is a private, in-memory mount, not the host's /tmp.
    quiet(['mount', '-t', 'tmpfs', '-o', 'mode=1777,nosuid,nodev,noexec,size=512m', 'tmpfs', '/tmp'],
          'cannot create a short private Chromium temp directory')
    quiet(['mount', '-t', 'tmpfs', '-o', 'mode=0755,nosuid,nodev,noexec,size=8m', 'tmpfs', '/run'],
          'cannot hide host runtime sockets from the witness')
    require(not json.loads(quiet(['ip', '-j', 'route'], 'cannot inspect private routes', capture=True)),
            'unexpected route in browser namespace')


def runner_env(work, browser):
    home = work / 'browser-home'
    home.mkdir(mode=0o700)
    return {'HOME': str(home), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
           'TMPDIR': '/tmp', 'XDG_CONFIG_HOME': str(home / 'config'),
           'XDG_CACHE_HOME': str(home / 'cache'), 'XDG_DATA_HOME': str(home / 'data'),
           'PYTHONDONTWRITEBYTECODE': '1', 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD': '1',
           'P0_BROWSER_URL': f'https://{HOST}', 'P0_BROWSER_LOGIN': USER,
           'P0_BROWSER_EXECUTABLE': str(browser), 'P0_BROWSER_FIXTURE': str(FIXTURE_ALIAS),
           'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/tmp/no-session-bus',
           'DBUS_SYSTEM_BUS_ADDRESS': 'unix:path=/tmp/no-system-bus'}


async def connect(path, seconds):
    end = time.monotonic() + seconds
    while True:
        try:
            return await asyncio.open_unix_connection(path)
        except (FileNotFoundError, ConnectionRefusedError):
            require(time.monotonic() < end, 'QEMU virtio socket did not appear')
            await asyncio.sleep(0.1)


def forgejo_handoff(root, phase, policy, op, sid, data):
    first = phase == 'first-use'
    require(phase in PHASES and (op, sid) == (b'J' if first else b'K', 0), 'foreign Forgejo frame')
    worker = runpy.run_path(str(RUNNER.with_name('guest_forgejo_worker.py')))
    try:
        binding, _, _ = worker['unpack'](data, SEARCH_PHASE[phase], policy)
    except ValueError:
        raise TransportError('invalid Forgejo handoff envelope') from None
    path = root/'site-custody.json'
    if first:
        require(absent(path), 'Forgejo custody already claimed')
        (root/'forgejo').mkdir(mode=0o700, exist_ok=False)
        (root/'forgejo').chmod(0o700)
        private_file(path, worker['encode'](binding))
    else:
        require(private_read(path) == worker['encode'](binding), 'different original Forgejo custody')


def sogo_handoff(root, phase, policy, op, sid, data):
    first = phase == 'first-use'
    require(phase in PHASES and (op, sid) == (b'G' if first else b'B', 0), 'foreign SOGo frame')
    worker = runpy.run_path(str(RUNNER.with_name('guest_sogo.py')))
    try:
        binding, _, _ = worker['unpack'](data, SEARCH_PHASE[phase], policy)
    except ValueError:
        raise TransportError('invalid SOGo handoff envelope') from None
    path = root/'site-custody.json'
    if first:
        require(absent(path) and absent(root/'sogo'), 'SOGo custody already claimed')
    else:
        require(private_read(path) == worker['wire'](binding), 'different original SOGo custody')


def grafana_broker():
    return runpy.run_path(str(RUNNER.with_name('guest_grafana_supervisor.py')))


def grafana_handoff(root, phase, policy, command, op, sid, data):
    require((op,sid)==(b'E' if phase=='first-use' else b'U',0), 'foreign Grafana frame')
    try:
        grafana_broker()['checked_handoff'](root/'grafana',SEARCH_PHASE[phase],policy,command[6],*command[-2:],data)
    except (OSError, KeyError, TypeError, ValueError):
        raise TransportError('invalid Grafana handoff or original custody') from None


def qbt_broker():
    return runpy.run_path(str(RUNNER.with_name('qbittorrent_host.py')))


def qbt_ui_command(root, phase, browser, command):
    require(phase in PHASES and len(command)==14 and command[:7]==['/usr/bin/python3','-IB',str(RUNNER),
            '--fixture',str(FIXTURE_ALIAS),'--phase',phase] and command[7:10]==['--chromium',str(browser),'--chromium-sha256'] and
            re.fullmatch(r'[a-f0-9]{64}',command[10]) and command[11]=='--playwright-module' and command[13]==ACCOUNT_UI,
            'foreign qBittorrent browser predecessor')
    return ['/usr/bin/python3','-IB',str(RUNNER.with_name('qbittorrent_guest_ui.py')),str(root),phase,
            str(browser),command[12],command[10],RUNNER_SHA256]


def metrics_broker():
    return runpy.run_path(str(RUNNER.with_name('guest_prometheus_broker.py')))


async def isolated(work, outer_net, browser, boot_budget, runner_budget, command, *,
                   custody_root=None, phase='legacy', policy_sha=None, searxng=False, owner_delivery=False, wikijs=False, ntfy=False, alertmanager=False, seafile=False, forgejo=False, sogo=False, metrics_fd=None, grafana=False, qbittorrent=False):
    metrics = metrics_fd is not None
    if qbittorrent:
        require(not any((grafana,metrics,sogo,forgejo,seafile,ntfy,alertmanager,wikijs,searxng)) and
                phase in PHASES and custody_root is not None and owner_delivery == (phase == 'first-use'),
                'mixed qBittorrent observer authorities')
        qbt_command = qbt_ui_command(custody_root,phase,browser,command)
    if grafana:
        require(not any((metrics,sogo,forgejo,seafile,ntfy,alertmanager,wikijs,searxng,owner_delivery)) and
                phase in PHASES and custody_root is not None and len(command)==12 and command[:6]==['/usr/bin/python3','-IB',
                str(RUNNER.with_name('guest_grafana_supervisor.py')),SEARCH_PHASE[phase],str(custody_root/'grafana'),policy_sha] and
                command[8]==str(browser) and all(re.fullmatch(r'[a-f0-9]{64}', command[i]) for i in (5,6,9)) and
                (command[-2:]==['-','-'] if phase=='first-use' else all(re.fullmatch(r'[a-f0-9]{64}', v) for v in command[-2:])),
                'foreign Grafana runner')
    if metrics:
        require(not any((sogo, forgejo, seafile, ntfy, alertmanager, wikijs, searxng)) and phase in PHASES and
                custody_root is not None and owner_delivery == (phase == 'first-use') and
                metrics_fd >= 3 and stat.S_ISSOCK(os.fstat(metrics_fd).st_mode) and
                len(command)==14 and command[:7]==['/usr/bin/python3','-IB',str(RUNNER),'--fixture',str(FIXTURE_ALIAS),'--phase',phase] and
                command[7:10]==['--chromium',str(browser),'--chromium-sha256'] and
                re.fullmatch(r'[a-f0-9]{64}', command[10]) and command[11]=='--playwright-module' and command[13]==ACCOUNT_UI,
                'foreign Prometheus predecessor or broker')
    if sogo:
        require(not any((forgejo, seafile, ntfy, alertmanager, wikijs, searxng, owner_delivery)) and phase in PHASES and
                custody_root is not None and len(command) == 9 and command[:6] == ['/usr/bin/python3','-IB',
                str(RUNNER.with_name('guest_sogo.py')), SEARCH_PHASE[phase], str(custody_root/'sogo'), policy_sha] and
                command[7] == str(browser), 'foreign SOGo runner')
    if forgejo:
        require(not any((seafile, ntfy, alertmanager, wikijs, searxng, owner_delivery)) and phase in PHASES and
                custody_root is not None and len(command) == 11 and command[:7] == ['/usr/bin/python3','-IB',
                str(RUNNER.with_name('guest_forgejo_worker.py')), '--v2-guest', SEARCH_PHASE[phase], str(custody_root/'forgejo'), policy_sha] and
                command[8] == str(browser) and (command[-1] == '-' if phase == 'first-use' else re.fullmatch(r'[a-f0-9]{64}', command[-1])),
                'foreign Forgejo runner')
    if seafile:
        require(not any((ntfy, alertmanager, wikijs, searxng, owner_delivery)) and phase in PHASES and
                custody_root is not None and len(command) == 11 and command[:6] == ['/usr/bin/python3','-IB',
                str(RUNNER.with_name('guest_seafile_host.py')),SEARCH_PHASE[phase],str(custody_root/'seafile'),policy_sha],
                'foreign Seafile V4 runner')
    if ntfy:
        require(phase in PHASES and not (alertmanager or searxng or owner_delivery or wikijs) and custody_root is not None and len(command)==12 and command[:6]==['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_ntfy_host.py')),SEARCH_PHASE[phase],str(custody_root/'ntfy'),policy_sha],'foreign ntfy runner')
    if alertmanager:
        require(not (ntfy or wikijs or searxng or owner_delivery) and phase in PHASES and custody_root is not None and len(command)==9 and command[:6]==['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_alertmanager_host.py')),SEARCH_PHASE[phase],str(custody_root/'alertmanager'),policy_sha], 'foreign Alertmanager runner')
    if wikijs:
        require(phase in PHASES and not searxng and not owner_delivery and custody_root is not None and
                command[:6] == ['/usr/bin/python3','-IB',str(RUNNER.with_name('wikijs-browser.py')),SEARCH_PHASE[phase],str(custody_root/'wikijs'),policy_sha] and len(command)==9,
                'foreign wiki runner')
    if searxng:
        require(phase in PHASES and custody_root is not None, 'SearXNG requires a new named lifecycle')
        search_command(custody_root, phase, command, 'run')  # before accepting credentials
    require(not owner_delivery or ((searxng or metrics or qbittorrent) and phase == 'first-use' and command[-1:] == [ACCOUNT_UI]),
            'owner delivery requires strict first use on the private search route')
    namespace_setup(work, outer_net, owner_delivery or ((wikijs or ntfy or alertmanager or seafile or grafana) and phase=='first-use'))
    rx, tx = await connect(work / 'browser.sock', boot_budget)
    bridge = Bridge(rx, tx)
    receiver = runner_wait = None
    try:
        try:
            # The opt-in observer collects pins before opening the handoff stream.
            op, sid, data = await asyncio.wait_for(frame(rx), boot_budget + (SEARCH_PIN_SECONDS if searxng or metrics or grafana or qbittorrent else 0))
        except (TimeoutError, asyncio.IncompleteReadError):
            raise TransportError('no guest handoff: check disposable boot, commissioning, TLS and virtio readiness') from None
        if wikijs or ntfy or alertmanager or seafile or forgejo or sogo or grafana:
            if grafana:
                grafana_handoff(custody_root,phase,policy_sha,command,op,sid,data)
            elif sogo:
                sogo_handoff(custody_root, phase, policy_sha, op, sid, data)
            elif forgejo:
                forgejo_handoff(custody_root, phase, policy_sha, op, sid, data)
            else:
                kinds=(b'S',b'T') if seafile else (b'Y',b'Z') if alertmanager else (b'N',b'R') if ntfy else (b'W',b'X')
                require((op,sid)==(kinds[phase!='first-use'],0), 'foreign roster handoff')
            async with AsyncExitStack() as servers:
                await servers.enter_async_context(await asyncio.start_server(bridge.accept,LOOP,PORT,limit=CHUNK*2))
                if phase=='first-use' and not (forgejo or sogo):
                    await servers.enter_async_context(await asyncio.start_server(lambda r,w:bridge.accept(r,w,b'M'),LOOP,2993,limit=CHUNK*2))
                receiver=asyncio.create_task(bridge.receive())
                env = runner_env(work, browser)
                if forgejo or sogo or grafana:
                    env = {key: value for key, value in env.items() if not key.startswith('P0_BROWSER_')}
                proc=await asyncio.create_subprocess_exec('unshare','-U','--map-user=1000','--map-group=1000','setpriv','--no-new-privs','--',*command,cwd=work,env=env,stdin=asyncio.subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                runner_wait=asyncio.create_task(proc.communicate(data));del data
                done,_=await asyncio.wait((runner_wait,receiver,bridge.failure),timeout=runner_budget,return_when=asyncio.FIRST_COMPLETED)
                require(runner_wait in done and receiver not in done and bridge.failure not in done and proc.returncode==0,'private roster browser runner stopped')
                runner_wait.result()
            return
        require(op == HANDOFF[phase] and sid == 0, 'unexpected guest handoff kind')
        root = custody_root or work
        fixture = root / 'keycloak'
        if phase != 'legacy':
            witness_fresh(fixture, phase)
        handoff(data, root, phase, policy_sha)
        del data
        if searxng or metrics or qbittorrent:
            try:
                pins = await asyncio.wait_for(frame(rx), 5)
            except (TimeoutError, asyncio.IncompleteReadError):
                raise TransportError('missing scoped application pins frame') from None
            if qbittorrent:
                accept_search_pins(root, phase, *pins, qbittorrent=True)
            elif searxng:
                accept_search_pins(root, phase, *pins)
            if owner_delivery:
                op, ident, data = await asyncio.wait_for(frame(rx), 5)
                require((op, ident) == (b'A', 0) and len(data) < 8400 and
                        re.fullmatch(HEX + rb'\n' + HEX + rb'\n' + CERT, data), 'invalid private mailbox handoff')
                password, mail_leaf, ca = data.split(b'\n', 2)
                mail_pins = {'leafSha256': mail_leaf.decode('ascii'), 'caSha256': sha(ca)}
                private_file(fixture / 'owner-mail.handoff', data)
                del data, password
            index = PHASES.index(phase)
            if metrics:
                extra = await asyncio.wait_for(frame(rx), 5)
                initial = metrics_broker()['accept'](root, phase, policy_sha, pins, extra, private_file)
                require(bool(initial)==owner_delivery, 'wrong Prometheus credential phase')
                metrics_input = b'\n'.join([*initial, ca]) if owner_delivery else b''
                if owner_delivery:
                    projection = json.loads(private_read(root/'metrics-projection.json'))
                    require(projection['mail'] == {'leafDerSha256':mail_pins['leafSha256'], 'caSha256':mail_pins['caSha256']},
                            'Prometheus mailbox pin mismatch')
                del initial, extra
            elif searxng:
                before = search_fingerprints(root, PHASES[:index])
            original_owner = fixture_fingerprints(root, PHASES[:index]) if index else None
        if phase != 'legacy':
            paths = (root / 'site-custody.json', *(fixture / n for n in (*SITE_INPUTS, 'replacement.txt')))
            sealed = tuple(sha(private_read(path)) for path in paths)
        env = runner_env(work, browser)
        async with await asyncio.start_server(bridge.accept, LOOP, PORT, limit=CHUNK * 2) as listener, AsyncExitStack() as listeners:
            if owner_delivery:
                mail_server = await listeners.enter_async_context(await asyncio.start_server(
                    lambda r, w: bridge.accept(r, w, b'M'), LOOP, 2993, limit=CHUNK * 2))
                require(mail_server.sockets[0].getsockname() == (LOOP, 2993), 'wrong private mail listener')
            require(listener.sockets[0].getsockname() == (LOOP, PORT), 'wrong listener')
            receiver = asyncio.create_task(bridge.receive())
            # UID/GID map to the original host owner, not host root. Remap to
            # non-root in the child; its net/mount capabilities vanish on exec.
            proc = await asyncio.create_subprocess_exec(
                'unshare', '-U', '--map-user=1000', '--map-group=1000',
                'setpriv', '--no-new-privs', '--', *command, *(['--verify-owner-delivery'] if owner_delivery else []),
                cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            runner_wait = asyncio.create_task(proc.wait())
            done, _ = await asyncio.wait((runner_wait, receiver, bridge.failure), timeout=runner_budget,
                                         return_when=asyncio.FIRST_COMPLETED)
            require(done and runner_wait in done and receiver not in done and bridge.failure not in done,
                    'browser runner timed out or virtio relay failed')
            require(runner_wait.result() == 0, 'browser runner failed; inspect its redacted result record')
            if phase != 'legacy':
                require(sealed == tuple(sha(private_read(path)) for path in paths), 'named runner changed its inputs')
            if searxng or metrics or qbittorrent:
                if phase == 'first-use':
                    (fixture / 'initial.txt').unlink()
                checked_witness(root, phase, account_ui=command[-1:] == [ACCOUNT_UI])
                if owner_delivery:
                    if not metrics:
                        mail_server.close()
                        await mail_server.wait_closed()
                    (fixture / 'owner-mail.handoff').unlink()
                    sync_directory(fixture)
                    checked_delivery(fixture, mail_pins)
                if original_owner is not None:
                    require(original_owner == fixture_fingerprints(root, PHASES[:index]), 'named runner changed original owner custody')
                owner = fixture_fingerprints(root, PHASES[:index + 1])
                if metrics:
                    extra = ['/usr/bin/python3','-IB',str(RUNNER.with_name('guest_prometheus_broker.py')),phase,str(root),
                             str(browser),command[12],command[10],str(metrics_fd)]
                    proc = await asyncio.create_subprocess_exec('unshare','-U','--map-user=1000','--map-group=1000',
                        'setpriv','--no-new-privs','--',*extra,cwd=work,env=env,pass_fds=(metrics_fd,),
                        stdin=asyncio.subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    runner_wait=asyncio.create_task(proc.communicate(metrics_input)); del metrics_input
                    done,_=await asyncio.wait((runner_wait,receiver,bridge.failure),timeout=runner_budget,return_when=asyncio.FIRST_COMPLETED)
                    require(runner_wait in done and receiver not in done and bridge.failure not in done and proc.returncode==0,
                            'Prometheus worker did not complete')
                    runner_wait.result()
                    require(owner==fixture_fingerprints(root,PHASES[:index+1]), 'Prometheus changed original owner evidence')
                    return
                if qbittorrent:
                    extra = qbt_command
                else:
                    require(before == search_fingerprints(root, PHASES[:index]), 'named runner changed SearXNG inputs')
                    extra = search_command(root, phase, command, 'run')
                proc = await asyncio.create_subprocess_exec(
                    'unshare', '-U', '--map-user=1000', '--map-group=1000',
                    'setpriv', '--no-new-privs', '--', *extra,
                    cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                runner_wait = asyncio.create_task(proc.wait())
                done, _ = await asyncio.wait((runner_wait, receiver, bridge.failure), timeout=runner_budget,
                                             return_when=asyncio.FIRST_COMPLETED)
                require(runner_wait in done and receiver not in done and bridge.failure not in done and
                        runner_wait.result() == 0, 'scoped application browser failed, timed out or lost its relay')
                require(owner == fixture_fingerprints(root, PHASES[:index + 1]) and absent(fixture / 'initial.txt') and
                        (qbittorrent or before == search_fingerprints(root, PHASES[:index])), 'application changed original custody')
    finally:
        for task in (receiver, runner_wait):
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        await bridge.close()


def checked_delivery(fixture, pins=None):
    intent = private_read(fixture / 'owner-mail.intent.json')
    fields = json.loads(intent)
    names = ('leafSha256', 'caSha256')
    require(all(isinstance(fields.get(n), str) and re.fullmatch(HEX, fields[n].encode('ascii')) for n in names),
            'missing private mailbox pin')
    require(intent == record({'firstUseIntentSha256': sha(private_read(fixture / 'first-use.intent.json')),
            'ownerSubject': json.loads(private_read(fixture / 'site.json'))['subject'],
            'action': 'receive-and-redeem-once', **(pins if pins is not None else {n:fields[n] for n in names})}),
            'wrong private delivery intent')
    result = private_read(fixture / 'owner-mail.result.json')
    require(absent(fixture / 'owner-mail.handoff') and result == record({'intentSha256':sha(intent),
            'sameSubjectNativeAccountReturn': True, 'ownerInboxVerificationRedeemed': True}), 'wrong private delivery result')
    return sha(result)


FORGEJO_SCOPED_IMAGE = 'e1f3d65cf08bbdac4be816e276db5b77fd11958de8104e7e2e50f2c80a2f1df4'


def policy(notice, owner_mail=False, wiki=False, ntfy=False, *, alerts=False, consent=False, seafile=False, forgejo=False):
    if alerts:
        require(not any((owner_mail, wiki, ntfy, consent, seafile, forgejo)) and notice is not None and
                notice.resolve(strict=True) == notice, 'mixed Alertmanager policy choices')
        original = private_read(notice)
        require(original == (b'P0-COMMISSION-ALERTMANAGER1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
                             b'qbittorrent=not-accepted\nowner-mail=private-delivery\nalertmanager-excluded=alertsvisitor\n'
                             b'No product notices selected.\n'), 'original notice-free ALERTMANAGER1 policy required')
        return original
    if forgejo:
        require(not any((owner_mail, wiki, ntfy, alerts, consent, seafile)) and notice is not None and
                notice.resolve(strict=True) == notice, 'mixed Forgejo policy choices')
        original = private_read(notice)
        require(original == (b'P0-COMMISSION-FORGEJO1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
                             b'qbittorrent=not-accepted\nforgejo-roster=owner-collaborator-nonmember\nNo product notices selected.\n'),
                'original notice-free disposable Forgejo roster required')
        return original
    if seafile:
        require(notice is None and not (owner_mail or wiki or ntfy or alerts or consent), 'mixed Seafile V4 policy choices')
        return (b'P0-COMMISSION-V4\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\n'
                b'owner-mail=private-delivery\nseafile-reader=filesreader\nseafile-outsider=filesoutsider\nNo product notices selected.\n')
    if ntfy:
        # This argument is a completed operator-authored record, not free text
        # from which the runner can infer acceptance. Preserve its exact bytes.
        require(not (alerts or owner_mail or wiki) and notice.resolve(strict=True)==notice and notice.is_file(),'mixed or unsafe ntfy policy')
        data = private_read(notice)
        fields=data.split(b'\n',7)
        require(len(data)<=49152 and len(fields)==8 and fields[:3]==[b'P0-COMMISSION-NTFY1',b'owner-login=labowner',b'owner-email=labowner@p0.invalid'] and fields[3] in (b'qbittorrent=accept-notice',b'qbittorrent=not-accepted') and fields[4:7]==[b'owner-mail=private-delivery',b'ntfy-subscriber=ntfyreader',b'ntfy-visitor=ntfyvisitor'] and fields[7].strip() and all(c=='\n' or c.isprintable() and c not in '<>' for c in fields[7].decode('utf-8')),'original NTFY1 policy required')
        return data
    wiki_fields = ('owner-mail=private-delivery\nwiki-member-a=wikieditora\n'
                   'wiki-member-b=wikieditorb\nwiki-nonmember=wikivisitor\n')
    if notice is None:
        require(not (alerts or consent or (wiki and owner_mail)), 'mixed product notice choices')
        version, choice = ('V3', wiki_fields) if wiki else (('V2', 'owner-mail=private-delivery\n') if owner_mail else ('V1', ''))
        # The nonempty trailing text field is a scope statement,
        # not a Planka notice or the operator's acceptance of any product terms.
        return (f'P0-COMMISSION-{version}\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
                'qbittorrent=not-accepted\n' + choice + 'No product notices selected.\n').encode()
    with notice.open('rb') as source:
        content = source.read(2049).decode('utf-8')
    require(len(content.encode()) <= 2048 and content.strip() and
            all(c == '\n' or (c.isprintable() and c not in '<>') for c in content),
            'expected a short, public disposable Planka notice')
    version, choice = ('V2', 'owner-mail=private-delivery\n') if owner_mail else ('V1', '')
    if wiki:
        require(not owner_mail, 'mixed identity policy'); version='V3'
        choice=wiki_fields
    return (f'P0-COMMISSION-{version}\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
            'qbittorrent=accept-notice\n' + choice + content.rstrip('\n') + '\n').encode()


# Size the *new blank filesystem*, not the recovery operation: cold_copy still
# encrypts, restores and compares every logical byte. Never shrink an existing site.
_COMPACT_SITES = {
    ('forgejo--workflow--web--browser', FORGEJO_SCOPED_IMAGE): 16,
    ('keycloak--workflow--web--browser', '987daa6b48719b56c13e30df3402e296e4a811eb94cbf8a6234b43aa8e288bba'): 16,
    ('searxng--workflow--web--browser', '980330fc11ff37103d033da971fbf98c553bf5c8f9e307279d72c2130863f57e'): 24,
    ('seafile--workflow--web--browser', '2da2bb45d359b1d21cb6e746ea0b06ffb17140a287b65bf5750da14fd438210c'): 32,
}


def scoped_site_gib(case, image_pin):
    return _COMPACT_SITES.get((case, image_pin), 56 if case == 'seafile--workflow--web--browser' else 52)


def new_site(work, site_gib, *, scope=None):
    require(type(site_gib) is int and (48 <= site_gib <= 96 or site_gib == _COMPACT_SITES.get(scope)),
            'unexpected disposable site size for this image')
    disk = work / 'site.raw'
    with disk.open('xb') as stream:
        stream.truncate(site_gib * 1024**3)
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
                and st.st_uid == os.getuid() and st.st_blocks == 0, 'site must be a new standalone sparse file')
    quiet(['/usr/sbin/mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E', 'root_owner=0:0,root_perms=0700', disk],
          'cannot format new disposable site')
    return disk, site_disk_uuid(disk)


ISSUER_TRACE = b'P0-BROWSER issuer-'
ISSUER_TIMEOUT = b'P0-BROWSER issuer-v1 timeout'
COUNT = rb'(?:0|[1-9][0-9]{0,2}|-)'
ISSUER_SAMPLE = re.compile(
    rb'P0-BROWSER issuer-v1 sample ([1-9][0-9]{0,2}) '
    rb'(active|activating|inactive|failed|failed-timeout|unknown) '
    + COUNT + rb'/' + COUNT + rb' ' + COUNT + rb'/' + COUNT + rb'/' + COUNT
    + rb' (present|missing|unknown) (yes|no|unknown) (verified|unconfirmed|unknown) '
    rb'(200|[1-5]xx|none) (ready|unconfirmed)')


class IssuerTrace:
    """Diagnostic projection only; never contributes transport or shutdown evidence."""

    def __init__(self):
        self.waiting = False
        self.timed_out = False
        self.samples = ()
        self.last = 0

    def accept(self, record):
        if not self.waiting or self.timed_out or len(record) > 160:
            return
        if record == ISSUER_TIMEOUT:
            self.timed_out = True
            return
        if not ISSUER_SAMPLE.fullmatch(record):
            return
        _, _, _, seq, prepare, images, initializers, caddy, ip, tls, http, kc = record.split(b' ')
        seq = int(seq)
        if not self.last < seq <= 128:
            return
        if not self.counts(images) or not self.counts(initializers):
            return
        if ((ip != b'unknown' and caddy != b'present') or
                (ip == b'yes') != (tls != b'unknown') or (http != b'none' and tls != b'verified')):
            return
        self.last = seq
        self.samples = (*self.samples[-1:], (seq, prepare, images, initializers, caddy, ip, tls, http, kc))

    @staticmethod
    def counts(group):
        parts = group.split(b'/')
        *counts, total = [None if part == b'-' else int(part) for part in parts]
        if all(n is None for n in counts):
            return total is None or total <= 128
        return total is not None and total <= 128 and all(n is not None and n <= total for n in counts)

    def report_failure(self):
        if not self.waiting:
            return
        for seq, *values in self.samples:
            labels = ('prepare', 'images-present/selected', 'init-started/completed/selected',
                      'caddy', 'identity-web-ip', 'discovery-tls', 'discovery-http', 'keycloak')
            fields = ' '.join(f'{label}={value.decode("ascii")}' for label, value in zip(labels, values))
            print(f'Guest issuer wait sample {seq}: {fields}', file=sys.stderr)
        if self.timed_out:
            print('Guest issuer wait: timed out', file=sys.stderr)


def watch_shutdown(console, evidence, settled, phase='legacy', issuer_trace=None, init_trace=None):
    # Never store or print a raw serial line. These fixed progress labels are diagnostic
    # only, not assertions. Suppress repeats and unknown/torn lines.
    stages = {b'P0-BROWSER stage ' + name.encode(): name for name in
              ('mount', 'policy', 'issuer', 'subject', 'custody', 'certificate', 'handoff', 'search-ready', 'seafile-tls', 'seafile-roles', 'relay',
               'kc-db-permission', 'kc-readonly', 'kc-invalid-code', 'kc-invalid-client', 'kc-token-error',
               'kc-service-error', 'kc-postgres-error')}
    overlong = False
    for line in iter(lambda: console.readline(16384), b''):
        if not line.endswith(b'\n'):
            overlong = True
            continue
        if not overlong:
            record = line.removesuffix(b'\n').removesuffix(b'\r')
            # Quarantine any mixed line containing the trace namespace, even
            # with diagnostics disabled; never feed it to shutdown matching.
            if b'P0-BROWSER init-' in record:
                # One bounded post-handoff sample. Diagnostic only: even a mixed line that
                # contains apparent success or shutdown markers contributes no evidence.
                if init_trace is not None and b'P0-BROWSER stage relay' not in stages:
                    m = re.fullmatch(rb'P0-BROWSER init-v1 unconfirmed (0|[1-9][0-9]{0,2}) (prepare|plan|row|started|completed|unit-state)', record)
                    if m and int(m[1]) <= 128 and (m[1] == b'0') == (m[2] in (b'prepare', b'plan')):
                        init_trace['last'] = (int(m[1]), m[2].decode('ascii'))
                continue
            if ISSUER_TRACE in record:
                if issuer_trace is not None:
                    issuer_trace.accept(record)
                continue
            stage = stages.pop(record, None)
            if stage is not None:
                if issuer_trace is not None:
                    if stage == 'issuer':
                        issuer_trace.waiting = True
                    elif stage in ('subject', 'custody', 'certificate', 'handoff', 'relay'):
                        issuer_trace.waiting = False
                print(f'Guest {phase}: {stage}', flush=True)
            if record == INIT_READY:
                settled.set()
            if re.search(rb'Unmounted .*var-lib-p0\.mount.* /var/lib/p0\.', line):
                evidence.add('site-unmounted')
            if b'System Power Off' in line:
                evidence.add('system-power-off')
        overlong = False


def await_initializers(guest, settled, seconds):
    deadline = time.monotonic() + seconds
    while not settled.is_set() and (remaining := deadline - time.monotonic()) > 0:
        require(guest.poll() is None, 'guest exited while waiting for native initializers')
        settled.wait(min(0.25, remaining))
    if not settled.is_set():
        raise InitializerSettlementTimeout('native initializers did not settle successfully within the grace period')


def stop(proc, qmp, seconds):
    try:
        require(proc.poll() is None, 'QEMU exited before controlled shutdown')
        powerdown(qmp)
        try:
            code = proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            raise ShutdownTimeout('ACPI shutdown timed out') from None
        require(code == 0, 'QEMU shutdown failed')
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def fsck(disk):
    quiet(['/usr/sbin/e2fsck', '-fn', disk], 'disposable test disk did not pass offline filesystem check', timeout=300)


def file_identity(path):
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def cold_command(arguments, error, timeout):
    # The helper forks age. Do not leave it holding a disk or unnamed output
    # inode on timeout/interruption. All subprocess output stays discarded.
    with subprocess.Popen([sys.executable, '-IB', str(COLD_TOOL), *map(str, arguments)],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          start_new_session=True) as proc:
        try:
            rc = proc.wait(timeout=timeout)
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise
        require(rc == 0, error)


RECIPIENT = re.compile(rb'age1[0-9a-z]{58}')


def recovery_store(value, run, archive_dir=None):
    require(bool(value), 'configure an independent P0SITE recovery store')
    store=Path(value)
    for path in (store, *(p for p in (run, archive_dir) if p is not None)):
        require(path.is_absolute() and path.resolve()==path, 'noncanonical recovery or run path')
    st=store.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700 and
            all(not (store.is_relative_to(p) or p.is_relative_to(store)) for p in (run,archive_dir) if p is not None),
            'recovery store must be owner-only and separate from run and archive directories')
    return store


def site_disk_uuid(source):
    raw=quiet(['/usr/sbin/blkid','-p','-s','UUID','-o','value',source], 'cannot identify P0SITE',capture=True).strip()
    require(re.fullmatch(UUID,raw), 'invalid site UUID')
    return raw.decode('ascii')


def recovery_recipient(key):
    st=key.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and
            stat.S_IMODE(st.st_mode)==0o400, 'unsafe original recovery identity')
    raw=quiet(['/usr/bin/age-keygen','-y',key], 'cannot read original recovery recipient',capture=True).strip()
    require(RECIPIENT.fullmatch(raw), 'invalid original recovery recipient')
    return raw.decode('ascii')


def provision_recovery(store, work, site):
    # Only the fresh-site launcher calls this. A durable site claim is made before
    # generation. An incomplete claim may be inspected but never regenerates a key.
    require(re.fullmatch(UUID,site.encode('ascii')), 'invalid recovery site UUID')
    store=recovery_store(store,work)
    intent=work/'recovery-intent.json'
    fresh=absent(intent)
    if fresh:
        private_file(intent,record({'schemaVersion':2,'siteUuid':site,'claimNonce':secrets.token_hex(32)}))
    expected=private_read(intent)
    claim=json.loads(expected)
    nonce=claim.get('claimNonce')
    require(isinstance(nonce,str) and re.fullmatch(HEX,nonce.encode('ascii')) and
            expected==record({'schemaVersion':2,'siteUuid':site,'claimNonce':nonce}), 'recovery site intent changed')
    entry=store/site
    if fresh:
        entry.mkdir(mode=0o700)
        entry.chmod(0o700)
        sync_directory(store)
    key=entry/'identity.agekey'
    fd=os.open(entry,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        require(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700, 'unsafe recovery claim')
        fcntl.flock(fd,fcntl.LOCK_EX)
        store_claim=entry/'claim.json'
        if fresh:
            private_file(store_claim,expected)
        require(private_read(store_claim)==expected, 'original recovery claim does not match')
        if fresh:
            pending=entry/'identity.pending'
            quiet(['/usr/bin/age-keygen','-o',pending], 'recovery key generation failed')
            pending.chmod(0o400)
            with pending.open('rb') as stream: os.fsync(stream.fileno())
            require(absent(key), 'recovery identity already exists')
            pending.rename(key)
            os.fsync(fd)
        recipient=recovery_recipient(key)
        payload={'schemaVersion':1,'siteUuid':site,'recipient':recipient,'recipientSha256':sha(recipient.encode('ascii'))}
        binding=work/'recovery-binding.json'
        if absent(binding):
            private_file(binding,record(payload))
        require(private_read(binding)==record(payload), 'original recovery binding changed')
        return payload
    finally:
        os.close(fd)


def restore_site_archive(store, binding, archive, restored, timeout):
    site, recipient=binding['siteUuid'],binding['recipient']
    require(re.fullmatch(UUID,site.encode('ascii')) and RECIPIENT.fullmatch(recipient.encode('ascii')) and
            binding['recipientSha256']==sha(recipient.encode('ascii')), 'invalid original recovery binding')
    store=recovery_store(store,restored.parent,archive.parent)
    entry=store/site
    st=entry.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700,
            'unsafe original recovery claim')
    key=entry/'identity.agekey'
    require(recovery_recipient(key)==recipient, 'original recovery identity does not match the site')
    cold_command(['restore',archive,key,restored], 'authenticated no-clobber cold restore failed',timeout)


def cold_copy(work, source, timeout, *, expected_cut=None, recovery=None):
    source_id = file_identity(source)
    if expected_cut is not None:
        expected_id, expected_sha = expected_cut
        require(expected_id == source_id and re.fullmatch(r'[a-f0-9]{64}', expected_sha), 'stopped source changed before cold copy')
    archive, restored = (work / name for name in ('site.age', 'restored.raw'))
    require(all(absent(path) for path in (archive, restored)), 'cold artifact path already exists')
    # age streams the whole logical disk, including holes; a raw restore allocates it too.
    # Avoid starting a known-impossible recovery. This is an estimate, not a reservation.
    size = source_id[2]
    require(shutil.disk_usage(work).free >= 2 * size + max(16 * 1024**2, size // 100),
            'insufficient free space for a full encrypted archive and independent restore')
    require(recovery is not None, 'site has no provisioned recovery identity')
    store,binding=recovery
    recipient=binding['recipient']
    require(site_disk_uuid(source)==binding['siteUuid'] and RECIPIENT.fullmatch(recipient.encode('ascii')) and
            binding['recipientSha256']==sha(recipient.encode('ascii')), 'cold source does not match the recovery binding')
    require(file_identity(source) == source_id, 'stopped source changed before encryption')
    source_hash = digest(source) if expected_cut is None else expected_sha
    backup = ['backup', source, recipient, archive, '--expected-source-sha256', source_hash]
    cold_command(backup, 'encrypted cold backup failed', timeout)
    restore_site_archive(store,binding,archive,restored,timeout)
    st = restored.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid() and
            stat.S_IMODE(st.st_mode) == 0o600 and not source.samefile(restored) and
            st.st_size == source_id[2] and digest(restored) == source_hash and file_identity(source) == source_id,
            'restored disk is not an independent byte-exact copy')
    fsck(restored)
    return restored, source_id, source_hash


def cycle(args, image, browser, work, source, uuid, commission, *, case=None):
    root_id, root_hash = file_identity(image), digest(image)
    policy_sha = sha(commission)
    prior = search_prior = original_delivery = None
    owner_mail = getattr(args, 'private_owner_mail', False)
    searxng = getattr(args, 'searxng', False)
    account_ui = getattr(args, 'account_ui_readback', False)
    wiki = getattr(args, 'wikijs', False)
    alerts = getattr(args, 'alertmanager', False)
    ntfy=getattr(args,'ntfy',False)
    seafile=getattr(args,'seafile',False)
    forgejo=getattr(args,'forgejo',False)
    sogo=getattr(args,'sogo',False)
    metrics=getattr(args,'prometheus',False)
    grafana=getattr(args,'grafana',False)
    qb=getattr(args,'qbittorrent',False)
    if qb:
        require(case is not None and work==case.root/'vm' and not any((metrics,grafana,sogo,forgejo,seafile,ntfy,alerts,wiki,searxng)) and
                case.binding['case']==QBT_CASE and owner_mail and account_ui and case.binding.get('privateOwnerDelivery') is True and
                not getattr(args,'accept_disposable_qbt_notice',False) and root_hash==case.image_sha and
                policy_sha==case.binding['policySha256'], 'foreign qBittorrent lifecycle')
        qbt = qbt_broker()
        require(qbt['policy_record'](commission)==commission, 'qBittorrent requires original operator policy bytes')
    elif grafana:
        require(case is not None and work==case.root/'vm' and not any((metrics,sogo,forgejo,seafile,ntfy,alerts,wiki,owner_mail,searxng,account_ui)) and
                case.binding['case']=='grafana--workflow--web--browser' and root_hash==case.image_sha==args.grafana_image_sha256 and
                policy_sha==case.binding['policySha256']==args.grafana_policy_sha256, 'foreign Grafana lifecycle')
        gf=grafana_broker(); original=None; grafana_pins=('-','-')
    elif metrics:
        require(case is not None and account_ui and owner_mail and not any((searxng,wiki,alerts,ntfy,seafile,forgejo,sogo)) and
                case.binding['case']=='prometheus--workflow--web--browser' and case.binding.get('privateOwnerDelivery') is True and
                root_hash==case.image_sha and policy_sha==case.binding['policySha256'], 'foreign Prometheus lifecycle')
        mb=metrics_broker(); metrics_original=None
    elif sogo:
        require(case is not None and not any((forgejo, seafile, ntfy, alerts, wiki, owner_mail, searxng, account_ui)) and
                case.binding['case']=='sogo--workflow--web--browser' and root_hash==case.image_sha and
                policy_sha==case.binding['policySha256']==args.sogo_policy_sha256, 'wrong SOGo authority')
        sg=runpy.run_path(str(RUNNER.with_name('guest_sogo.py'))); gr=work/'sogo'; sealed={}; original=None
    elif forgejo:
        require(case is not None and not any((seafile, ntfy, alerts, wiki, owner_mail, searxng, account_ui)) and
                case.binding['case']=='forgejo--workflow--web--browser' and root_hash==case.image_sha and
                policy_sha==case.binding['policySha256']==args.forgejo_policy_sha256, 'wrong Forgejo authority')
        fj=runpy.run_path(str(RUNNER.with_name('guest_forgejo_worker.py'))); fr=work/'forgejo'; sealed={}; original=None
    elif seafile:
        require(case is not None and not any((ntfy, alerts, wiki, owner_mail, searxng, account_ui)) and
                case.binding['case']=='seafile--workflow--web--browser' and root_hash==case.image_sha and
                policy_sha==case.binding['policySha256'], 'wrong Seafile V4 authority')
        import importlib.util
        spec = importlib.util.spec_from_file_location('guest_seafile_host', RUNNER.with_name('guest_seafile_host.py'))
        sf = importlib.util.module_from_spec(spec); spec.loader.exec_module(sf)
        sr, sealed, original = work/'seafile', {}, None
    elif ntfy:
        require(case is not None and not (alerts or wiki or owner_mail or searxng or account_ui) and case.binding['case']=='ntfy--workflow--web--browser' and root_hash==case.image_sha and policy_sha==case.binding['policySha256'],'wrong ntfy authority')
        nw=runpy.run_path(str(RUNNER.with_name('guest_ntfy_host.py')));nr=work/'ntfy';sealed={};original=None
    elif alerts:
        require(case is not None and not (wiki or owner_mail or searxng or account_ui) and case.binding['case']=='alertmanager--workflow--web--browser' and root_hash==case.image_sha and policy_sha==case.binding['policySha256'], 'wrong Alertmanager case')
        wk=runpy.run_path(str(RUNNER.with_name('guest_alertmanager_host.py'))); wr=work/'alertmanager'; sealed={}
    elif wiki:
        require(case is not None and not (owner_mail or searxng or account_ui) and case.binding['case']=='wikijs--workflow--web--browser' and root_hash==case.image_sha and policy_sha==case.binding['policySha256'], 'wrong roster or case authority')
        wk = runpy.run_path(str(RUNNER.with_name('wikijs-browser.py'))); wr=work/'wikijs'; sealed={}
    elif case is not None:
        expected_case = ('searxng' if searxng else 'keycloak') + '--workflow--web--browser'
        require(account_ui and case.binding['case'] == expected_case and root_hash == case.image_sha and
                policy_sha == case.binding['policySha256'], 'wrong case image, policy or UI predicate')
    if alerts: args.alerts_casepin=case.records['case-intent.json']

    def check_service_originals(index):
        if grafana:
            try:
                matches = gf['recovery_inputs'](case,work) == grafana_pins
            except (OSError, KeyError, TypeError, ValueError):
                raise TransportError('original Grafana custody changed before recovery') from None
        elif metrics:
            matches = mb['recovery_inputs'](case,work) == metrics_original
        elif sogo:
            matches = sg['fingerprints'](gr) == sealed and sg['checks'](gr, SEARCH_PHASE[PHASES[index-1]], case.original) == original
        elif forgejo:
            _, _, _, inputs = fj['verify_phase'](fr, SEARCH_PHASE[PHASES[index-1]], original, policy_sha)
            matches = inputs == sealed
        else:
            matches = sf.fingerprints(sr) == sealed if seafile else (nw['fingerprints'](nr) == sealed if ntfy else wk['fingerprints'](wr) == sealed)
        require(sha(private_read(work / 'site-custody.json')) == case.original and matches,
                'original service custody changed before recovery')

    provisioned=getattr(args,'site_recovery',None)
    def copy_for_site(where, disk, timeout, **options):
        if provisioned is not None:
            options['recovery']=provisioned
        return cold_copy(where,disk,timeout,**options)

    for index, phase in enumerate(PHASES):
        try:
            if provisioned is not None:
                require(private_read(work/'recovery-binding.json')==record(provisioned[1]), 'original recovery binding changed')
            scoped_recovery = index > 0 and (ntfy or wiki or alerts or seafile or forgejo or sogo or metrics or grafana)
            if scoped_recovery:
                check_service_originals(index)  # refuse before issuing an intent or allocating a restore
            if case is not None:
                case.begin(phase)
            if grafana and not index:
                private_file(work/gf['POLICY_FILE'], commission)
            disk = source
            if phase == 'restore':
                recovery = getattr(args, 'new_recovery_dir', None) or work
                if recovery != work:
                    recovery.mkdir(mode=0o700, exist_ok=False)
                    recovery.chmod(0o700)
                if not qb:
                    disk, source_id, source_hash = copy_for_site(recovery, source, args.cold_seconds)
            command = runner_command(args, browser, phase)
            if grafana:
                command += list(grafana_pins)
            if ntfy:
                command += [case.pending,original or '-',str(args.playwright_module),str(browser),args.chromium_sha256]
            if seafile:
                command += [sha(sf.sf.raw(sealed)) if index else '-']
            if forgejo:
                command += [original or '-']
            phase_dir = work / phase
            phase_dir.mkdir(mode=0o700)
            if prior is not None:
                require(prior == fixture_fingerprints(work, PHASES[:index]), 'original fixture changed before boot')
            if search_prior is not None:
                require(search_prior == search_fingerprints(work, PHASES[:index]), 'prior SearXNG evidence changed before boot')
            witness_fresh(work / 'keycloak', phase)
            # The scoped case holds the stopped original exclusively throughout the restored VM's life.
            if qb and phase=='restore':
                fence=qbt['restore_source'](case,source,recovery,args.cold_seconds,copy_for_site)
            else:
                fence=case.source_fence(source) if case is not None and phase=='restore' else nullcontext()
            with fence as restored:
                if qb and phase=='restore':
                    disk,source_id,source_hash=restored
                if (ntfy or forgejo or alerts) and phase=='restore':
                    # cold_copy validated these bytes before releasing its own
                    # leases. Refuse a changed source before boot, under the
                    # live restore fence, rather than after releasing grants.
                    label = 'Alertmanager' if alerts else 'Forgejo' if forgejo else 'ntfy'
                    require(file_identity(source)==source_id, label + ' stopped source changed before restore boot')
                if scoped_recovery:
                    check_service_originals(index)  # cold copy may have taken time; no credentials released yet
                if metrics:
                    with mb['supervise'](case,phase,work,args.boot_seconds+2*args.runner_seconds+SEARCH_PIN_SECONDS+180) as (fd, metrics_result):
                        run_phase(args,image,browser,phase_dir,disk,uuid,commission if not index else None,
                                  command,phase=phase,custody_root=work,policy_sha=policy_sha,metrics_fd=fd)
                else:
                    run_phase(args, image, browser, phase_dir, disk, uuid, commission if index == 0 else None,
                              command, phase=phase, custody_root=work, policy_sha=policy_sha,
                              **({'qbt_case':case} if qb else {}))
                if grafana and index:
                    check_service_originals(index)
            if grafana:
                sitepin=sha(private_read(work/'site-custody.json'))
                current=gf['checks'](work/'grafana',SEARCH_PHASE[phase],sitepin)
                require((not index or current[0]==original) and file_identity(image)==root_id and
                        sha(private_read(work/gf['POLICY_FILE']))==policy_sha, 'original Grafana custody or image changed')
                if phase=='restore':
                    require(file_identity(source)==source_id and digest(source)==source_hash and digest(image)==root_hash,
                            'Grafana stopped source changed')
                original,grafana_pins=current[0],current
                case.completed(phase,sitepin,current[1],source_hash if phase=='restore' else None,grafana=original)
                continue
            if sogo:
                current = sg['fingerprints'](gr)
                require(all(current.get(k)==v for k,v in sealed.items()) and file_identity(image)==root_id,
                        'changed original SOGo custody or image')
                sitepin = sha(private_read(work/'site-custody.json'))
                oracle = sg['checks'](gr, SEARCH_PHASE[phase], sitepin)
                require(not index or oracle == original, 'SOGo original record changed')
                sealed, original = current, oracle
                if phase=='restore':
                    require(file_identity(source)==source_id and digest(source)==source_hash and digest(image)==root_hash,
                            'SOGo stopped source changed')
                witness = sha(private_read(gr/(SEARCH_PHASE[phase]+'.witness')))
                case.completed(phase, sitepin, witness, source_hash if phase=='restore' else None, sogo=oracle)
                continue
            if forgejo:
                binding, original, witness, current = fj['verify_phase'](fr, SEARCH_PHASE[phase], original, policy_sha)
                require(all(current.get(k)==v for k,v in sealed.items()) and private_read(work/'site-custody.json')==fj['encode'](binding) and
                        file_identity(image)==root_id, 'changed original Forgejo custody or image')
                sealed = current
                if phase=='restore':
                    require(file_identity(source)==source_id and digest(source)==source_hash and digest(image)==root_hash, 'Forgejo stopped source changed')
                case.completed(phase, sha(fj['encode'](binding)), witness, source_hash if phase=='restore' else None, forgejo=original)
                continue
            if seafile:
                current = sf.fingerprints(sr)
                require(all(current.get(k)==v for k,v in sealed.items()), 'Seafile original custody changed')
                sealed = current
                phase_name = SEARCH_PHASE[phase]
                oracle = sf.result(sr, phase_name)['file']
                require(not index or oracle==original, 'Seafile original file changed')
                original = oracle
                require(file_identity(image)==root_id, 'Seafile image changed')
                if phase=='restore':
                    require(file_identity(source)==source_id and digest(source)==source_hash and digest(image)==root_hash, 'Seafile source changed')
                private_file(phase_dir/'verified.json',record({'phase':phase,'policyInjected':not index,'nativeInitializersSettled':True,
                    'cleanShutdown':True,'offlineFsck':True,'originalFileOracle':oracle,
                    **({'independentAuthenticatedByteExactRestore': True,'sourceAndRootUnchanged': True} if phase=='restore' else {})}))
                sitepin=sha(private_read(work/'site-custody.json')); witness=sha(private_read(sr/(phase_name+'.result.json')))
                case.completed(phase,sitepin,witness,source_hash if phase=='restore' else None,seafile=oracle)
                continue
            if ntfy:
                current=nw['fingerprints'](nr); require(all(current.get(k)==v for k,v in sealed.items()),'ntfy predecessor changed');sealed=current
                oracle=nw['checks'](nr,SEARCH_PHASE[phase],case.pending);require(not index or oracle==original,'ntfy replacement event');original=oracle
                require(file_identity(image)==root_id,'release changed')
                if phase=='restore':require(file_identity(source)==source_id and digest(source)==source_hash and digest(image)==root_hash,'ntfy source changed')
                sitepin=sha(private_read(work/'site-custody.json'));witness=sha(private_read(nr/(SEARCH_PHASE[phase]+'.result')))
                private_file(phase_dir/'verified.json',record({'phase':phase,'policyInjected':not index,'nativeInitializersSettled':True,'cleanShutdown':True,'offlineFsck':True,'originalNtfyOracle':oracle}))
                case.completed(phase,sitepin,witness,source_hash if phase=='restore' else None,ntfy=oracle);continue
            if wiki or alerts:
                current=wk['fingerprints'](wr); require(all(current.get(k)==v for k,v in sealed.items()),'original service custody changed during phase'); sealed=current
                sitepin=sha(private_read(work/'site-custody.json')); oracle=wk['checks'](wr,SEARCH_PHASE[phase],sitepin)
                require(file_identity(image)==root_id,'release changed')
                if phase=='restore': require(file_identity(source)==source_id and digest(source)==source_hash and digest(image)==root_hash,'original disk changed')
                private_file(phase_dir/'verified.json',record({'phase':phase,'policyInjected':not index,'nativeInitializersSettled':True,'cleanShutdown':True,'offlineFsck':True,('originalSilenceOracle' if alerts else 'originalWikiOracle'):oracle}))
                case.completed(phase,sitepin,sha(private_read(wr/(SEARCH_PHASE[phase]+'.result.json'))), source_hash if phase=='restore' else None,**{('silence' if alerts else 'wiki'):oracle})
                continue
            checked_witness(work, phase, account_ui=account_ui)
            if prior is not None:
                require(prior == fixture_fingerprints(work, PHASES[:index]), 'original fixture or prior evidence changed')
            prior = fixture_fingerprints(work, PHASES[:index + 1])
            if owner_mail:
                delivered = checked_delivery(work / 'keycloak')
                require(not index or delivered == original_delivery, 'original delivery receipt changed')
                original_delivery = delivered
            if searxng:
                quiet(search_command(work, phase, command, 'check'), 'invalid SearXNG checked result', timeout=30)
                if search_prior is not None:
                    require(search_prior == search_fingerprints(work, PHASES[:index]), 'prior SearXNG evidence changed')
                search_prior = search_fingerprints(work, PHASES[:index + 1])
            require(file_identity(image) == root_id, 'release image changed')
            if phase == 'restore':
                require(file_identity(source) == source_id and digest(source) == source_hash and digest(image) == root_hash,
                        'original cold source or release bytes changed')
            private_file(phase_dir / 'verified.json', record({'phase': phase, 'namedBrowserWitness': True,
                         'identityMatched': True, 'nativeInitializersSettled': True, 'policyInjected': index == 0,
                         'cleanShutdown': True, 'offlineFsck': True,
                         **({'keycloakAccountUiWitness': True} if account_ui else {}),
                         **({'searxngGroupRouteWitness': True, 'historicalQClientBinding': 'not-established'}
                            if searxng else {}),
                         **({'independentAuthenticatedByteExactRestore': True, 'sourceAndRootUnchanged': True}
                            if phase == 'restore' else {})}))
            if qb:
                witness=qbt['close_phase'](case,phase,source,source_hash if phase=='restore' else None)
                case.completed(phase,sha(private_read(work/'site-custody.json')),witness,
                               source_hash if phase=='restore' else None,delivery=original_delivery)
            elif metrics:
                current = mb['checked_inputs'](work,policy_sha)
                require(not index or current == metrics_original, 'Prometheus predecessor changed during phase')
                metrics_original = current
                require(len(metrics_result)==2 and metrics_result[0]==case.records['prometheus-'+phase+'.checked.json'] and
                        metrics_result[1]==case.records['prometheus-original-window.json'], 'missing checked Prometheus result')
                case.completed(phase,sha(private_read(work/'site-custody.json')),metrics_result[0],
                               source_hash if phase=='restore' else None,delivery=original_delivery,prometheus=metrics_result[1])
            elif case is not None:
                case.completed(phase, sha(private_read(work / 'site-custody.json')),
                               sha(private_read(work / 'keycloak' / (phase + '.result.json'))),
                               source_hash if phase == 'restore' else None,
                               **({'delivery': original_delivery} if owner_mail else {}),
                               search=(sha(private_read(work / 'searxng' / (SEARCH_PHASE[phase] + '.result.json'))),
                                       sha(private_read(work / 'searxng/source-oracle.json'))) if searxng else None)
        except (InitializerSettlementTimeout, ShutdownTimeout):
            raise
        except TransportError as exc:
            raise TransportError(f'{phase}: {exc}') from None
        except Exception:
            raise TransportError(f'{phase}: local setup, I/O or witness record failure') from None
    if ntfy or alerts or seafile or forgejo or sogo or metrics or qb: return
    if wiki:
        print('Verified disposable handbook INSTALL, no-policy reboot and independent cold restore.'); return
    if grafana:
        print('Verified disposable Grafana INSTALL, no-policy reboot and independent cold restore.'); return
    print('Verified disposable Keycloak browser lifecycle: first-use, no-policy reboot, and independent cold restore.')
    if searxng:
        print('Verified SearXNG guest journeys; historical QClient binding not established.')


def media_command(argv, stage, **kwargs):
    # Keep diagnostics on an explicit tool vocabulary; never print argv,
    # a caller-supplied filename or an underlying process exception.
    tool = Path(argv[0]).name
    require(tool in {'qemu-img','sfdisk','mcopy','dd','debugfs','unsquashfs'}, 'unknown media tool')
    try:
        return quiet(argv, stage, **kwargs)
    except FileNotFoundError:
        raise MissingMediaTool('required host media tool unavailable: ' + tool) from None


def standalone_image(image):
    info = json.loads(media_command(['qemu-img', 'info', '-f', 'qcow2', '--output=json', image],
                            'cannot inspect release QCOW2', capture=True))
    require('backing-filename' not in info and 'data-file' not in info['format-specific']['data'],
            'expected standalone read-only release QCOW2')
    return info


def owner_only_site_policy(image, scratch, *, seafile=False):
    """Read the owner-only policy from canonical live media."""
    return _image_site_policy(image, scratch, seafile=seafile)


FORGEJO_SCOPE_FILES = {
    'services.list': '34e8dc1b9b870a4cb92f14ba54eb89577a8258949d10c4aa747fef02028ad64f',
    'initializers.tsv': 'ea8c543c69b8565e0d6f15fed974f2b0eb9e62409e2908580556ae9cf43568cb',
    'images.tsv': '4f24022560539c97fb0593ecded667e19cf7e73b613c5eece18c6c45d02440d4',
    'site-forgejo-templates/forgejo-migration.env': '514c42cef6e1cb1f8c516f7c1fad2cc8c6f5d93877c3744bb96e89252d5077cf',
}


ALERTMANAGER_SCOPE_FILES = {
    'services.list': '27ba1a1e538a8b5e607582ec38dcd52de21e927699fec773de634c430e5c7f26',
    'initializers.tsv': '9f9d917ac1074ae94f420f7685400809ca1ca5413372db5b83fce49c28594b00',
    'images.tsv': '287362680c466e460ed4dcae639c65c86b4cad14109e99379b8cf5f58b82e096',
    'release-inputs/alertmanager.yml': '567fd4bd72a73c51d611e907bd05a76e9360ae1689c40b00e667f588f0fdfa4b',
    'site-templates/caddy.json': '4ec8e867dfc34ce084ab3f22bc62c0920cfe12f706c32d119371c4b52cdcd9d3',
    'site-alertmanager-templates/identity-realm.json': '5ec559a2c72f590c5677a2e759103abdb60363793abc95289a6241c5b76b218b',
    'site-alertmanager-templates/identity-runtime.env': '1d0863ca320fc26ab548ed881c4cee5919a71d474a7ecf45013cec1e7ae54f85',
    'site-alertmanager-templates/mail-seed.json': '9e997b4ee71f88aa1b6a6313a90080900ddab5f2d05436808e56a35c1c6a733a',
    'site-alertmanager-templates/mail-users.json': '33a47d91a01abdd8cd1654849aaea3b3ac57d4e4ea0cc5e64f7911a183eec251',
}


def scoped_alertmanager_site_policy(image, scratch):
    return _image_site_policy(image, scratch, alerts=True)


def scoped_forgejo_site_policy(image, scratch):
    return _image_site_policy(image, scratch, forgejo=True)


def scoped_wiki_site_policy(image, scratch):
    """Read back the exact notice-free handbook projection, not just roster support."""
    return _image_site_policy(image, scratch, wiki=True)


WIKI_SCOPE_FILES = {
    'services.list': '6c0dc7d881f7560b84ae6ee8369ba8ffe828de5ded85f93100cf42b649fac171',
    'initializers.tsv': '7c50ed583ffe42e4cec2de5717f8b43e6f89319cded3f33103487539794708b7',
    'images.tsv': '067ac264df5b84adfa2956cb56bde68de26a3b409463ebf5ca6de9f03429b4c8',
    'site-wiki-templates/identity-realm.json': '6b6c7106d8f10b34c5078d3a3b4052208d38c4724112b2277032c553f4e5aba8',
    'site-wiki-templates/identity-runtime.env': '1d0863ca320fc26ab548ed881c4cee5919a71d474a7ecf45013cec1e7ae54f85',
    'site-wiki-templates/mail-seed.json': '1aaeccec3b8c51c033fa130f2c163db47900c0daf747d7a86ace81fa61f03227',
    'site-wiki-templates/mail-users.json': 'b1b07503afe9b9097a2470ac0ddf2c4594bba37e6a61af71b474788123ebd026',
}


def qbittorrent_review_site_policy(image, scratch):
    """Offline profile readback is not approval or legal consent."""
    return _image_site_policy(image, scratch, review='qbittorrent')


def erpnext_review_site_policy(image, scratch):
    """Offline profile readback; no setup operator, Company or scope admission."""
    return _image_site_policy(image, scratch, review='erpnext')


def mas_review_site_policy(image, scratch):
    """Offline check of the distinct MAS1 (not ELEMENT1) capability."""
    return _image_site_policy(image, scratch, review='matrix-authentication-service')


def element_review_site_policy(image, scratch):
    """Offline check of the chat-only ELEMENT1 capability."""
    return _image_site_policy(image, scratch, review='element')


def _image_site_policy(image, scratch, *, seafile=False, review=None, wiki=False, forgejo=False, alerts=False):
    """Read selected policy from canonical live media, without booting or mounting it."""
    info = standalone_image(image)
    require(image.stat().st_mode & 0o222 == 0 and 0 < info['virtual-size'] <= (8 if seafile else 5) * 1024**3,
            'site policy requires a read-only small canonical image')
    before = file_identity(image)
    with tempfile.TemporaryDirectory(dir=scratch, prefix='.site-policy-') as temp:
        raw, squash = (Path(temp) / name for name in ('image.raw', 'root.squashfs'))
        media_command(['qemu-img', 'convert', '-m', '1', '-f', 'qcow2', '-O', 'raw', image, raw],
              'cannot read canonical release media', timeout=120)
        table = json.loads(media_command(['/usr/sbin/sfdisk', '--json', raw], 'cannot inspect release partition',
                                 capture=True))['partitiontable']
        parts = table['partitions']
        require(table['label'] == 'gpt' and table['sectorsize'] == 512 and len(parts) in (1, 2) and
                parts[0]['start'] == 2048 and parts[0]['type'] == 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B',
                'site policy requires canonical GPT live media')
        if len(parts) == 1:
            media_command(['mcopy', '-i', f'{raw}@@1048576', '::/live/filesystem.squashfs', squash],
                  'cannot read canonical FAT live root', timeout=120)
        else:
            p = parts[1]
            require(seafile and p['name'] == 'P0ROOT' and p['type'] == '0FC63DAF-8483-4772-8E79-3D69D8477DE4' and
                    p['start'] == 65 * 2048 and p['size'] % 2048 == 0 and
                    0 < p['size']*512 <= info['virtual-size']-65*1024**2, 'unexpected canonical ext4 live media')
            ext = Path(temp) / 'live.ext4'
            media_command(['dd', f'if={raw}', f'of={ext}', 'bs=1M', 'skip=65', f"count={p['size']//2048}",
                   'iflag=fullblock', 'conv=sparse', 'status=none'], 'cannot read live partition', timeout=120)
            require('"' not in str(squash) and '\n' not in str(squash), 'unsafe readback path')
            media_command(['/usr/sbin/debugfs', '-R', f'dump /live/filesystem.squashfs "{squash}"', ext],
                  'cannot read canonical ext4 live root', timeout=120)
        if seafile:
            template = media_command(['unsquashfs','-cat',squash,'usr/share/p0/site-seafile-templates/seafile-users.json'],
                             'missing image V4 template', capture=True)
            doc = json.loads(template)
            require(set(doc) == {'schema','owner','reader','outsider'} and doc['schema'] == 'p0-seafile-roster-v1',
                    'unexpected image V4 template')
            realm = media_command(['unsquashfs','-cat',squash,'usr/share/p0/site-seafile-templates/identity-realm.json'],
                                 'missing image V4 issuer template', capture=True)
            require(sha(realm) == '5bd97ca3d0919e3a8db0e1991b6417693902381af22208de558685c214311e9a',
                    'unexpected V4 issuer UserInfo projection')
        data = media_command(['unsquashfs', '-cat', squash, 'usr/share/p0/site-policy.list'],
                     'cannot read image-bound site policy', capture=True)
        if review is not None:
            fields, config = {
                'qbittorrent': (b'qbt-legal\nqbt-private-peer\n', b'd4f0b8622da58717c2baa61cc05e3d597b72032121a2cba9af29f0e334461346'),
                'erpnext': (b'erp-roster\n', b'4f81a4ebc448bd8a33890190146b5fe84b24ab5d9ad191793ec83f5e4ca0b78e'),
                'matrix-authentication-service': (b'mas-roster\n', b'ccb3b6b88c4f0218f26bfcbb6b6ed4311045e093b535ee6c192d64da0293f46e'),
                'element': (b'element-roster\n', b'c1bbbfe33653e37530c2bfdae0d9c10f4c99441c310131106e7c2882f849915d'),
            }[review]
            require(data == b'owner-email\nowner-login\n' + fields, 'missing exact scoped site policy')
            inventory = media_command(['unsquashfs','-cat',squash,'usr/share/p0/images.tsv'],
                              'cannot read image-bound OCI pin', capture=True)
            prefix = review.encode('ascii') + b'.oci\t'
            rows = [line for line in inventory.splitlines() if line.startswith(prefix)]
            require(rows == [prefix+config], 'unexpected scoped OCI config ID')
        else:
            require(data == b'owner-email\nowner-login\n', 'selected image does not have owner-only site policy')
        if wiki or forgejo or alerts:
            scope_files = ALERTMANAGER_SCOPE_FILES if alerts else FORGEJO_SCOPE_FILES if forgejo else WIKI_SCOPE_FILES
            for name, digest_pin in scope_files.items():
                contents = media_command(['unsquashfs','-cat',squash,'usr/share/p0/'+name],
                                 'missing exact scoped live-root projection',capture=True)
                label = 'scoped Alertmanager' if alerts else 'scoped Forgejo' if forgejo else 'scoped handbook'
                require(sha(contents)==digest_pin, label + ' projection differs from the reviewed bundle')
    require(file_identity(image) == before, 'release image changed during site policy readback')
    return sha(data)


def require_ntfy_notice_decision(image, scratch, commission, image_pin):
    decision = commission.splitlines()[3]
    require(decision in (b'qbittorrent=accept-notice', b'qbittorrent=not-accepted'),
            'invalid original NTFY1 notice decision')
    if decision == b'qbittorrent=not-accepted':
        # A complete NTFY1 stays byte-for-byte original. Nonacceptance is
        # usable only if the exact immutable image needs no product notice.
        owner_only_site_policy(image, scratch)
        require(digest(image) == image_pin, 'NTFY1 image changed after notice readback')


def launch(args, command, *, case=None):
    require(os.getuid() != 0, 'run as the unprivileged owner, not root')
    forgejo = getattr(args, 'forgejo', False)
    # The case, not a missing service boolean, selects which legal decision applies.
    require(bool(getattr(args, 'alertmanager', False)) ==
            (case is not None and case.binding['case'] == 'alertmanager--workflow--web--browser'),
            'mismatched Alertmanager launch profile')
    require(not forgejo or (case is not None and case.binding['case'] == 'forgejo--workflow--web--browser' and
            case.image_sha == FORGEJO_SCOPED_IMAGE and args.lifecycle and not command), 'requires the scoped Forgejo case')
    require(not any(getattr(args,k,False) for k in ('sogo','prometheus','grafana','qbittorrent','erpnext','mas','element')) and
            (case is None or case.binding['case'] not in ('grafana--workflow--web--browser','qbittorrent--workflow--web--browser',
               'erpnext--workflow--web--browser','matrix-authentication-service--workflow--web--browser','element--workflow--web--browser')), 'Scoped browser live admission held')
    image = args.image.resolve(strict=True)
    work = args.run.parent.resolve(strict=True) / args.run.name
    browser = args.browser.resolve(strict=True)
    require(image.is_file() and os.access(browser, os.X_OK) and browser.is_file(), 'expected release image and selected Chromium')
    with browser.open('rb') as executable:
        require(executable.read(4) == b'\x7fELF', 'choose the actual Chromium ELF, not its shell wrapper')
    dirs = [work / phase for phase in PHASES] if args.lifecycle else [work]
    require(all(not any(c in str(p) for c in ',\n\r') for p in (image, work)) and
            all(len(os.fsencode(p / 'browser.sock')) < 108 for p in dirs),
            'QEMU path is too long or contains a reserved character')
    recovery = getattr(args, 'new_recovery_dir', None)
    if recovery is not None:
        require(args.lifecycle and recovery.is_absolute() and recovery.resolve() == recovery and
                not any(c in str(recovery) for c in ',\n\r') and not recovery.is_relative_to(work) and
                absent(recovery) and recovery.parent.is_dir() and recovery.parent.stat().st_uid == os.getuid() and
                stat.S_IMODE(recovery.parent.stat().st_mode) == 0o700,
                'recovery requires a new canonical path under a private owned parent')
    if args.lifecycle:
        runner_command(args, browser, 'first-use')  # admit before touching a disk
        require(digest(browser) == args.chromium_sha256, 'selected Chromium SHA-256 did not match')
        if getattr(args, 'searxng', False):
            admit_search_code()
    commission = policy(args.planka_notice, getattr(args, 'private_owner_mail', False), getattr(args,'wikijs',False),
                        getattr(args,'ntfy',False), alerts=getattr(args,'alertmanager',False), consent=args.accept_disposable_qbt_notice,
                        seafile=getattr(args,'seafile',False), forgejo=forgejo)
    if getattr(args, 'alertmanager', False):
        require(case is not None and case.binding['case'] == 'alertmanager--workflow--web--browser' and args.lifecycle and
                not command and not args.accept_disposable_qbt_notice and
                case.binding.get('alertsNoticeFreePolicySha256') == sha(b'owner-email\nowner-login\n') and
                sha(commission) == args.alerts_policy_sha256 == case.binding['policySha256'] and
                digest(image) == case.image_sha, 'original Alertmanager image or policy missing')
    elif getattr(args,'ntfy',False):
        require(case is not None and sha(commission) == case.binding['policySha256'] == args.ntfy_policy_sha256 and
                not args.accept_disposable_qbt_notice, 'original NTFY1 operator policy missing')
        require_ntfy_notice_decision(image, work.parent, commission, case.image_sha)
    elif forgejo:
        require(sha(commission) == case.binding['policySha256'] == args.forgejo_policy_sha256 and
                case.binding['forgejoNoticeFreePolicySha256'] == sha(b'owner-email\nowner-login\n') and
                digest(image) == case.image_sha, 'Forgejo source image or policy changed')
    elif args.planka_notice is None:
        policy_key = 'wikiNoticeFreePolicySha256' if getattr(args,'wikijs',False) else 'ownerOnlySitePolicySha256'
        require(case is not None and not args.accept_disposable_qbt_notice and
                case.binding.get(policy_key) == sha(b'owner-email\nowner-login\n') and
                sha(commission) == case.binding['policySha256'] and digest(image) == case.image_sha,
                'requires image-bound owner-only site policy')
    else:
        require(args.accept_disposable_qbt_notice, 'requires explicit acceptance for this disposable site only')
    require(1 <= args.cpus <= 8 and 512 <= args.memory_mib <= 65536 and
            1 <= args.boot_seconds <= 14400 and 1 <= args.runner_seconds <= 14400 and
            1 <= args.shutdown_seconds <= 900 and 1 <= args.init_grace_seconds <= 14400 and
            1 <= args.cold_seconds <= 14400, 'out-of-range witness budget')
    store = recovery_store(getattr(args,'recovery_store',None),case.root if case is not None else work,recovery) if args.lifecycle else None
    standalone_image(image)
    before = file_identity(image)
    work.mkdir(mode=0o700)
    work.chmod(0o700)  # clear inherited setgid
    sync_directory(work.parent)
    if args.site_gib < 48:
        require(case is not None and case.binding.get('siteGiB') == args.site_gib and digest(image) == case.image_sha,
                'compact site requires the original scoped image and size binding')
        disk, uuid = new_site(work, args.site_gib, scope=(case.binding['case'], case.image_sha))
    else:
        disk, uuid = new_site(work, args.site_gib)
    if args.lifecycle:
        binding=provision_recovery(store,work,uuid)
        args.site_recovery=(store,binding)
        if case is not None:
            case.publish('recovery-binding.json', {**binding,'caseIntentSha256':case.records['case-intent.json']})
        if case is None:
            cycle(args, image, browser, work, disk, uuid, commission)
        else:
            cycle(args, image, browser, work, disk, uuid, commission, case=case)
    else:
        run_phase(args, image, browser, work, disk, uuid, commission, command)
        require(file_identity(image) == before, 'release image changed')
        print('Private no-NIC browser runner exited successfully; disposable disk checked clean.')


def run_phase(args, image, browser, work, disk, uuid, commission, command, *,
              phase='legacy', custody_root=None, policy_sha=None, metrics_fd=None, qbt_case=None):
    qb = getattr(args,'qbittorrent',False)
    require(qb == (qbt_case is not None), 'invalid qBittorrent actor binding')
    if qb:
        require(phase in PHASES and custody_root==qbt_case.root/'vm' and work==custody_root/phase and
                qbt_case.binding['case']==QBT_CASE and policy_sha==qbt_case.binding['policySha256'] and
                (phase!='first-use' or (commission is not None and sha(commission)==policy_sha)) and
                not any(getattr(args,k,False) for k in ('prometheus','grafana','sogo','forgejo','seafile','ntfy','alertmanager','wikijs','searxng')) and
                len(os.fsencode(work/'qbt.sock'))<108, 'foreign qBittorrent observer')
        qbt_ui_command(custody_root,phase,browser,command)
        qbt=qbt_broker()
        qbt['f'].bound(qbt_case,phase)
        actor=GUEST.with_name('qbittorrent-actor.py')
        actor_bytes=actor.read_bytes()
        require(actor.resolve()==actor and sha(actor_bytes)==QBT_ACTOR_SHA, 'qBittorrent actor source changed')
    metrics = getattr(args,'prometheus',False)
    grafana = getattr(args,'grafana',False)
    require(not grafana or phase in PHASES, 'invalid Grafana phase')
    require(metrics == (metrics_fd is not None) and (not metrics or phase in PHASES), 'invalid Prometheus broker handoff')
    require(phase in HANDOFF and (commission is not None) == (phase in ('legacy', 'first-use')),
            'invalid phase commission topology')
    qmp, serial, vars_file = (work / name for name in ('qmp.sock', 'browser.sock', 'vars.fd'))
    shutil.copyfile(FIRMWARE / 'OVMF_VARS_4M.fd', vars_file)
    vm = ['qemu-system-x86_64', '-name', 'p0-disposable-browser', '-nodefaults', '-machine', 'q35,accel=kvm',
          '-cpu', 'host', '-m', str(args.memory_mib), '-smp', str(args.cpus), '-display', 'none', '-monitor', 'none',
          '-nic', 'none', '-qmp', f'unix:{qmp},server=on,wait=off', '-serial', 'stdio',
          '-drive', f'if=pflash,format=raw,readonly=on,file={FIRMWARE / "OVMF_CODE_4M.fd"}',
          '-drive', f'if=pflash,format=raw,file={vars_file}',
          '-drive', f'if=virtio,format=qcow2,readonly=on,file={image}', '-drive', f'if=virtio,format=raw,file={disk}',
          '-device', 'virtio-serial-pci,id=browser_bus', '-chardev', f'socket,id=browser,path={serial},server=on,wait=off',
          '-device', 'virtserialport,bus=browser_bus.0,chardev=browser,name=p0.disposable.browser']
    searxng = getattr(args, 'searxng', False)
    require(not searxng or phase in PHASES, 'SearXNG requires a new named lifecycle')
    observer_seconds = args.boot_seconds + args.runner_seconds + 180
    observer_args = (args.boot_seconds,)
    if phase != 'legacy':
        observer_seconds += args.init_grace_seconds
        if searxng or metrics or grafana or qb:
            observer_seconds += SEARCH_PIN_SECONDS + args.runner_seconds
        observer_args += (phase, policy_sha, observer_seconds)
        if getattr(args,'ntfy',False): observer_args += ('ntfy',)
        if getattr(args,'forgejo',False): observer_args += ('forgejo',)
        if getattr(args,'sogo',False): observer_args += ('sogo',)
        if metrics: observer_args += ('prometheus',)
        if grafana: observer_args += ('grafana',)
        if qb: observer_args += ('qbittorrent',)
        if getattr(args,'seafile',False): observer_args += ('seafile', args.seafile_image_sha256)
        if getattr(args,'alertmanager',False): observer_args += ('alertmanager', args.alerts_casepin)
        if getattr(args,'wikijs',False): observer_args += ('wikijs',)
        if searxng:
            observer_args += ('searxng-mail' if phase == 'first-use' and getattr(args, 'private_owner_mail', False) else 'searxng',)
    issuer_trace = None
    if phase in ('legacy', 'first-use') and not (grafana or qb) and not (getattr(args, 'no_issuer_trace', False) or getattr(args, 'forgejo', False) or getattr(args, 'sogo', False)):
        observer_args += ('issuer-trace',)
        issuer_trace = IssuerTrace()
    public={'p0-commission-v1': commission} if commission is not None else {}
    if qb:
        public['p0-qbt-actor']=actor_bytes
        vm += ['-chardev',f'socket,id=qbt,path={work / "qbt.sock"},server=on,wait=off',
               '-device','virtserialport,bus=browser_bus.0,chardev=qbt,name=p0.disposable.qbt']
    if getattr(args,'seafile',False):
        public['p0-seafile-observer']=GUEST.with_name('guest-seafile-observe.sh').read_bytes()
    if getattr(args,'alertmanager',False):
        public['p0-alertmanager-native']=RUNNER.with_name('guest_alertmanager_native.sh').read_bytes()
    vm += diagnostics(uuid, GUEST, observer_seconds, observer_args=observer_args, independent=True,
                      public_credentials=public, import_credentials=tuple(public))
    ns = ['unshare', '-Urnmpf', '--mount-proc', '--kill-child', '--propagation', 'private',
          sys.executable, '-B', str(Path(__file__).resolve()), '--isolated', str(work),
          os.readlink('/proc/self/ns/net'), str(browser), str(args.boot_seconds), str(args.runner_seconds)]
    if phase != 'legacy':
        ns += ['--cycle-phase', str(custody_root), phase, policy_sha]
        if getattr(args,'ntfy',False): ns += ['--ntfy']
        if getattr(args,'forgejo',False): ns += ['--forgejo']
        if getattr(args,'sogo',False): ns += ['--sogo']
        if grafana: ns += ['--grafana']
        if qb: ns += ['--qbittorrent'] + (['--owner-delivery'] if phase=='first-use' else [])
        if getattr(args,'seafile',False): ns += ['--seafile']
        if getattr(args,'alertmanager',False): ns += ['--alertmanager']
        if getattr(args,'wikijs',False): ns += ['--wikijs']
        if metrics:
            ns += ['--prometheus',str(metrics_fd)]
            if phase=='first-use': ns += ['--owner-delivery']
        if searxng:
            ns += ['--searxng']
            if phase == 'first-use' and getattr(args, 'private_owner_mail', False): ns += ['--owner-delivery']
    ns += command
    # On the full scoped appliance the issuer and the other initializer branches boot
    # concurrently. An early browser handoff must not discard their remaining boot window.
    boot_deadline = time.monotonic() + args.boot_seconds
    with subprocess.Popen(vm, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as guest:
        evidence, settled = set(), threading.Event()
        init_trace = {}
        drain = threading.Thread(target=watch_shutdown, args=(guest.stdout, evidence, settled, phase, issuer_trace, init_trace), daemon=True)
        drain.start()
        grace_started = False
        try:
            if qb:
                qbt['observe'](qbt_case,phase,work,args.boot_seconds+args.runner_seconds)
            with subprocess.Popen(ns, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  **({'pass_fds': (metrics_fd,)} if metrics else {})) as witness:
                try:
                    while witness.poll() is None:
                        require(guest.poll() is None, 'QEMU exited during private browser witness')
                        time.sleep(0.25)
                    require(witness.returncode == 0, 'private browser witness failed; inspect any redacted fixture stage')
                finally:
                    if witness.poll() is None:
                        witness.kill()  # --kill-child tears down the PID namespace (including Chromium)
                        witness.wait()
            if phase != 'legacy':
                grace_started = True
                seconds = args.init_grace_seconds
                if getattr(args, 'settle_within_boot', False):
                    seconds = max(seconds, boot_deadline - time.monotonic())
                await_initializers(guest, settled, seconds)
                print(f'Host {phase}: initializer settlement verified; requesting ACPI shutdown', flush=True)
        except BaseException as error:
            if guest.poll() is None:
                try:
                    # Ordinary witness failure gets a grace period. On owner cancellation or
                    # a broken stopped-source lease, request ACPI shutdown immediately instead.
                    if isinstance(error, TransportError) and phase != 'legacy' and not grace_started:
                        with suppress(TransportError):
                            await_initializers(guest, settled, args.init_grace_seconds)
                finally:
                    with suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                        stop(guest, qmp, args.shutdown_seconds)
            if isinstance(error, InitializerSettlementTimeout) and 'last' in init_trace:
                row, check = init_trace['last']
                print(f'Guest {phase}: last unconfirmed initializer check: plan-row={row} check={check}', file=sys.stderr)
            if issuer_trace is not None:
                with suppress(OSError):
                    drain.join(1)
                    issuer_trace.report_failure()
            raise
        else:
            stop(guest, qmp, args.shutdown_seconds)
            drain.join(5)
            require(not drain.is_alive() and evidence == {'site-unmounted', 'system-power-off'},
                    'missing clean guest unmount and power-off')
        finally:
            if phase in ('legacy', 'first-use'):
                ((custody_root or work) / 'keycloak' / 'initial.txt').unlink(missing_ok=True)
            shutil.rmtree(work / 'browser-home', ignore_errors=True)
    fsck(disk)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        if sys.argv[1:2] == ['--isolated']:
            work, net, browser, boot, runner, *command = sys.argv[2:]
            options = {}
            if command[:1] == ['--cycle-phase']:
                root, phase, policy_sha, *command = command[1:]
                options = dict(custody_root=Path(root), phase=phase, policy_sha=policy_sha)
                if command[:1]==['--ntfy']:options['ntfy']=True;command=command[1:]
                if command[:1]==['--forgejo']:options['forgejo']=True;command=command[1:]
                if command[:1]==['--sogo']:options['sogo']=True;command=command[1:]
                if command[:1]==['--grafana']:options['grafana']=True;command=command[1:]
                if command[:1]==['--qbittorrent']:
                    options['qbittorrent']=True; command=command[1:]
                    if command[:1]==['--owner-delivery']:options['owner_delivery']=True;command=command[1:]
                if command[:1]==['--seafile']:options['seafile']=True;command=command[1:]
                if command[:1] == ['--alertmanager']:
                    options['alertmanager']=True; command=command[1:]
                if command[:1] == ['--wikijs']:
                    options['wikijs']=True; command=command[1:]
                if command[:1]==['--prometheus']:
                    options['metrics_fd']=int(command[1]); command=command[2:]
                    if command[:1]==['--owner-delivery']:options['owner_delivery']=True;command=command[1:]
                if command[:1] == ['--searxng']:
                    options['searxng'] = True
                    command = command[1:]
                    if command[:1] == ['--owner-delivery']:
                        options['owner_delivery'] = True
                        command = command[1:]
            asyncio.run(isolated(Path(work), net, Path(browser), int(boot), int(runner), command, **options))
            return 0
        class Parser(argparse.ArgumentParser):
            def error(self, message):
                self.exit(2, 'Invalid private browser arguments; see --help.\n')

        parser = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
        parser.add_argument('image', type=Path, help='standalone trusted test release QCOW2 (always read-only)')
        parser.add_argument('run', type=Path, help='new owner-only directory; no existing site disk is accepted')
        parser.add_argument('--planka-notice', type=Path, required=True)
        parser.add_argument('--accept-disposable-qbt-notice', action='store_true')
        parser.add_argument('--browser', type=Path, required=True, help='explicit local Chromium executable')
        parser.add_argument('--cpus', type=int, default=8)
        parser.add_argument('--memory-mib', type=int, default=32768)
        parser.add_argument('--boot-seconds', type=int, default=1800)
        parser.add_argument('--no-issuer-trace', action='store_true', help='disable redacted fresh-site issuer wait diagnostics')
        parser.add_argument('--runner-seconds', type=int, default=300)
        parser.add_argument('--shutdown-seconds', type=int, default=180)
        parser.add_argument('--site-gib', type=int, default=DEFAULT_SITE_GIB, choices=range(48, 97), metavar='48..96')
        parser.add_argument('--lifecycle', action='store_true', help='run the pinned three-phase Keycloak witness')
        parser.add_argument(ACCOUNT_UI, action='store_true', help='require stock Keycloak profile DOM readback in the lifecycle')
        parser.add_argument('--searxng', action='store_true', help='also witness private SearXNG in the new guest lifecycle')
        parser.add_argument('--new-recovery-dir', type=Path, help='optional NEW directory under an owned mode-0700 parent for the encrypted archive and independent restore')
        parser.add_argument('--recovery-store', type=Path, help='separate existing owner-only recovery store required for lifecycle runs')
        parser.add_argument('--chromium-sha256')
        parser.add_argument('--playwright-module', type=Path)
        parser.add_argument('--init-grace-seconds', type=int, default=600)
        parser.add_argument('--cold-seconds', type=int, default=7200, help='time budget per cold helper operation')
        argv = sys.argv[1:]
        cut = argv.index('--') if '--' in argv else len(argv)
        args, command = parser.parse_args(argv[:cut]), argv[cut + 1:]
        require(not args.searxng or args.lifecycle, 'SearXNG requires --lifecycle')
        require(not args.account_ui_readback or args.lifecycle, 'Account UI readback requires --lifecycle')
        if args.lifecycle:
            require(cut == len(argv) and args.chromium_sha256 and args.playwright_module,
                    'lifecycle requires Chromium SHA-256 and Playwright, and accepts no runner command')
        else:
            require(args.chromium_sha256 is None and args.playwright_module is None and
                    command and Path(command[0]).is_absolute() and os.access(command[0], os.X_OK),
                    'expected -- and an absolute executable path for the trusted local runner')
        # A background supervisor may inherit SIGINT=SIG_IGN. Enter the normal
        # interrupt/ACPI cleanup path directly rather than re-raising SIGINT.
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        launch(args, command)
        return 0
    except TransportError as exc:
        # TransportError here only carries fixed messages. Do not emit subprocess
        # exceptions with arguments, raw protocol values or browser diagnostics.
        print(f'private browser transport: {exc}', file=sys.stderr)
    except (Exception, KeyboardInterrupt):
        print('private browser transport: local setup, I/O or shutdown failure', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())

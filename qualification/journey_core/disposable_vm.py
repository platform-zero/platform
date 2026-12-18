#!/usr/bin/env python3
"""Disposable site fixture provider. Only loopback forwards; no guest Internet."""
import base64
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import threading
import time

# Legacy guest observer and versioned handoff files remain at their reviewed paths.
HERE = Path(__file__).resolve().parents[1]/'journeys/seafile'
IMAGE = HERE.parents[2] / 'image'
sys.path.insert(0, str(IMAGE))
from ovmf_test import diagnostics, FIRMWARE, powerdown


# PostgreSQL direct images only. Do not admit a new leaf recipient solely
# because the caller supplied a matching digest for an arbitrary image.
DIRECT_IMAGES = frozenset({
    '46335f33b56b892e004ec88fadca7b39724d2d3d14d6dff704cc6875cadf185b',  # PostgreSQL, six-unit native closure
})


# Explicit private diagnostics only. Neither this list nor DIRECT_IMAGES is
# authorization to publish a gateway or select a production release.
PRIVATE_SSO_IMAGES = frozenset({
    '4e0fe26ef5462a1e3b7be9e094e58372295f296af1ddc7c483683eb438bb54cc',  # reviewed OWNER1 Developer + Editor rehearsal only
    '65a8134d1ebef6082af6a9e89a9f1bd2ba1d771bcefc90a574797bdf3b05ae43',
    '6cce2431dd07fd72d4bb07bfc0bfdac0bf0f11f1d380059ed40f4765854d9b8e',  # PostgreSQL, Recorder admission, p0_corpus, atomic importer
    '6d64414e26d280aef3f1dcdefea9c3c4fbfd8227c571def263a3888f15d0ec80',  # private dual-profile rehearsal, 722 embedded members reviewed
})


@contextlib.contextmanager
def reviewed_leaf_image(root, pin, *, profile):
    allowed = {'direct': DIRECT_IMAGES, 'sso': PRIVATE_SSO_IMAGES}
    if profile not in allowed or pin not in allowed[profile]:
        raise ValueError('unreviewed private leaf image')
    with _leased_image(root,pin) as fd:
        yield fd


@contextlib.contextmanager
def _leased_image(root, pin):
    """Byte identity only. Managed-leaf recipients require the separate allowlist above."""
    if not re.fullmatch('[0-9a-f]{64}',pin):
        raise ValueError('expected a pinned image')

    def conflict(*_):
        raise RuntimeError('writer requested access to the private leaf image')

    # QEMU inherits this exact descriptor. A metadata mode check alone does
    # not fence an opener that already had write access before chmod.
    previous = signal.signal(signal.SIGIO, conflict)
    try:
        fd = os.open(root, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as image:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o222 or meta.st_nlink != 1 or
                    meta.st_uid != os.getuid()):
                raise ValueError('expected a reviewed immutable private leaf image')
            def unchanged():
                # A chmod or link can share the original filesystem clock tick.
                # Check actual attributes, not just ctime, on both sides of QEMU.
                current=os.fstat(fd)
                return (os.path.samestat(root.lstat(),meta) and
                        all(getattr(current,k)==getattr(meta,k) for k in
                            ('st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')) and
                        fcntl.fcntl(fd,fcntl.F_GETLEASE)==fcntl.F_RDLCK)
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
            if hashlib.file_digest(image, 'sha256').hexdigest() != pin or not unchanged():
                raise ValueError('expected a reviewed immutable private leaf image')
            os.lseek(fd,0,os.SEEK_SET)
            yield fd
            if not unchanged():
                raise ValueError('private leaf image changed')
    finally:
        signal.signal(signal.SIGIO, previous)


def direct_image(root, pin):
    return reviewed_leaf_image(root, pin, profile='direct')


def embed_database_probe(text):
    # Share the compressed, hash-checked public observer transport. Never put
    # application credentials or the commissioning policy inside this body.
    marker = 'raise SystemExit(1)  # @DATABASE_PROBE@'
    source = (HERE.parents[1]/'full_stack/database_probe.py').read_text()
    if (text.count(marker) != 1 or text.count('@DATABASE_PROBE@') != 1 or
            'END_PUBLIC_DATABASE_PROBE' in source or 'failure = probe(' not in source):
        raise ValueError('changed database witness framing')
    return text.replace(marker, source)


def workplace_case_inputs():
    # Public test helpers only. These are not application grants or account data.
    return {'p0-dashboard-grants': (HERE.parents[2]/'workplace/tests/dashboard_grants.py').read_bytes(),
            'p0-mail-envelope-test': (HERE.parent/'mailserver/envelope.py').read_bytes()}


def stopped_site(disk, timeline=None, *, audit, direct=False):
    # Only after QEMU has released the standalone raw file, before the
    # disposable directory goes away. No SQL clients or guest path exports.
    check = runpy.run_path(str(IMAGE/'cold-site.py'))['check_site']
    inspector = runpy.run_path(str(HERE.parents[1]/'integrity/sqlite_audit.py'))
    with inspector['reading'](disk) as fd:
        check(fd)
        sp.run(['/usr/sbin/e2fsck', '-fn', f'/proc/self/fd/{fd}'], pass_fds=(fd,), check=True,
               stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=240)
        if timeline is not None: timeline.event('site-disk-clean')
        if not audit: return None
        report = inspector['scan'](fd)
    if timeline is not None: timeline.event('application-sqlite-inventory', **report)
    signatures = report['signatures']
    if direct and signatures:
        raise ValueError('unexpected direct application SQLite database')
    if not direct and ('unreviewed' in signatures or signatures.get('jellyfin-library') != 1):
        raise ValueError('missing Jellyfin library or unreviewed application SQLite database')
    return report


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def vm_slot(*, timeout=1200, exclusive=False):
    # Each guest can grow to 16 GiB and imports cold OCI layers from shared
    # media. Bound only our local fixture concurrency; do not stop other VMs.
    state = Path.home() / '.local/state/p0-qualification'
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with contextlib.ExitStack() as locks:
        slots = []
        for number in range(2):
            fd = os.open(state / f'journey-vm-{number}.lock', os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            locks.callback(os.close, fd)
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_nlink != 1 or stat.S_IMODE(meta.st_mode) != 0o600:
                raise RuntimeError('invalid private VM slot')
            slots.append(fd)
        if exclusive:
            # Reserve both slots before even opening a large reader's image.
            # Never wait holding just one, or join an unrelated running VM.
            for fd in slots:
                fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
            if sp.run(['pgrep','-x','qemu-system-x86'],stdout=sp.DEVNULL,timeout=5).returncode!=1:
                raise RuntimeError('need exclusive disposable VM lifecycle')
            yield
            return
        deadline = time.monotonic() + timeout
        while True:
            for fd in slots:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                yield
                return
            if time.monotonic() >= deadline:
                raise RuntimeError('disposable VM slots are busy')
            time.sleep(1)


def observe_boot(stream, seen):
    # Drain the primary serial port but retain only fixed boot-phase categories.
    # UART1 remains the private credential handoff, never a log source.
    markers = {b'BdsDxe: failed to load': 'uefi-load-failed', b'UEFI Interactive Shell': 'uefi-shell',
               b'Linux version ': 'linux', b'Welcome to Debian': 'debian',
               b'You are in emergency mode': 'emergency-mode', b'Kernel panic': 'kernel-panic',
               b'Reached target multi-user.target': 'multi-user', b'p0-cold-observe.service': 'observer-unit',
               b'Stopping p0v3-vm-sidekiq.service': 'stopping-sidekiq',
               b'Stopped p0v3-vm-sidekiq.service': 'stopped-sidekiq',
               b'Stopping p0v3-vm-postgres.service': 'stopping-postgres',
               b'Stopped p0v3-vm-postgres.service': 'stopped-postgres',
               b'Unmounted var-lib-p0.mount': 'site-unmounted', b'System Power Off': 'power-off'}
    suffix = b''
    while chunk := stream.read1(4096):
        data = suffix + chunk
        for marker, category in markers.items():
            if marker in data:
                seen.add(category)
        suffix = data[-80:]


def stop_vm(proc, qmp, *, timeout=120):
    """Stop one disposable guest and return a fixed failure category, if any."""
    if proc.poll() is not None:
        return 'premature exit'
    reason = 'ACPI request failed'
    try:
        powerdown(qmp, deadline=time.monotonic()+5)
        # Several databases and the import store can still be flushing. Give
        # the running guest a bounded graceful stop, never credit a kill.
        reason = 'ACPI shutdown timed out'
        return 'nonzero exit' if proc.wait(timeout=timeout) else None
    except (OSError, RuntimeError, ValueError, sp.TimeoutExpired):
        proc.kill(); proc.wait()
        return reason


def fixture_inputs(suite):
    """Commissioning choices and exact client handoff; no VM lifecycle here."""
    native_only = suite in ('homeassistant-direct','grafana-direct','forgejo','forgejo-direct','sogo','localmail','localmail-direct','wiki-direct','jellyfin','jellyfin-direct','jupyterhub-direct','planka','mastodon','mastodon-direct','seafile-direct','onlyoffice-direct','donetick-direct','donetick-stock','element-direct','livekit-direct','erpnext-direct','firefly-direct')
    if suite in ('seafile-direct','seafile-sso'):
        roster = ['--seafile-roster','filesreader','filesoutsider']; cas = ('edge','seafile')
        roles = ('owner','reader','outsider'); kinds = ('native',) if native_only else ('issuer','mailbox')
        if not native_only: cas += ('identity',)
    elif suite == 'onlyoffice-sso':
        roster = ['--seafile-roster','filesreader','filesoutsider']; cas = ('identity','edge','seafile','onlyoffice-office')
        roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'onlyoffice-direct':
        roster = ['--seafile-roster','filesreader','filesoutsider']; cas = ('edge','seafile','onlyoffice-office')
        roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite in ('seafile','onlyoffice'):
        roster = ['--seafile-roster','filesreader','filesoutsider']
        cas = ('identity','edge','seafile'); roles = ('owner','reader','outsider'); kinds = ('issuer','native','mailbox')
        if suite == 'onlyoffice': cas += ('onlyoffice-office',)
    elif suite == 'mastodon-sso':
        roster = ['--social-sso-roster']; cas = ('identity','edge'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite in ('mastodon','mastodon-direct'):
        roster = []; cas = ('edge',); roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite == 'planka-sso':
        roster = ['--board-sso-roster']; cas = ('identity','edge')
        roles = ('owner','member-a','member-b','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'planka':
        roster = []; cas = ('edge',); roles = ('owner',); kinds = ('native',)
    elif suite in ('jellyfin','jellyfin-direct'):
        roster = []; cas = ('edge',); roles = (); kinds = ()
    elif suite == 'jellyfin-sso':
        roster = ['--media-sso-roster']; cas = ('edge','identity'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite in ('localmail','localmail-direct'):
        roster = ['--sogo-local-delivery']; cas = ('sogo','edge'); roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite == 'localmail-sso':
        roster = ['--sogo-sso-delivery']; cas = ('sogo','edge','identity'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'sogo-sso':
        roster = ['--sogo-sso-drafts']; cas = ('sogo','edge','identity'); roles = ('owner','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'sogo':
        roster = ['--sogo-private-drafts']; cas = ('sogo','edge'); roles = ('owner','outsider'); kinds = ('native',)
    elif suite == 'forgejo-sso':
        roster = ['--forgejo-sso-roster']; cas = ('identity','edge'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite in ('forgejo','forgejo-direct'):
        roster = ['--forgejo-roster']; cas = ('edge',); roles = ('owner','collaborator','nonmember'); kinds = ('initial',)
    elif suite in ('donetick-direct','donetick-stock'):
        roster = ['--donetick-native-roster','taskdoer','taskvisitor']; cas = () if suite=='donetick-stock' else ('edge',); roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite == 'jellyfin-case-sso':
        roster=[];cas=('identity','edge');roles=('reader','outsider','nonmember');kinds=('issuer','mailbox')
    elif suite == 'qbt-terminal':
        roster=[]; cas=('identity','edge'); roles=('owner','outsider'); kinds=('issuer','mailbox')
    elif suite == 'donetick-sso':
        roster = ['--donetick-roster','taskdoer','taskvisitor']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'donetick':
        roster = ['--donetick-roster','taskdoer','taskvisitor']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox','native')
    elif suite == 'firefly-sso':
        roster = ['--finance-sso-roster','ledgerwriter','ledgerpeer','ledgerdenied']; cas = ('finance-ingress','identity','edge'); roles = ('owner','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'firefly-direct':
        roster = ['--finance-native-roster','ledgerwriter','ledgerpeer']; cas = ('finance-ingress','edge'); roles = ('owner','outsider'); kinds = ('native',)
    elif suite == 'firefly':
        roster = ['--finance-peer','ledgerpeer']; cas = ('finance-ingress','identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'erpnext-direct':
        roster = ['--erp-native-roster','deskvisitor']; cas = ('edge',); roles = ('owner','outsider'); kinds = ('native',)
    elif suite == 'erpnext-sso':
        roster = ['--erp-roster','deskvisitor']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'erpnext':
        roster = ['--erp-roster','deskvisitor']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox','native')
    elif suite == 'jupyterhub-direct':
        roster = ['--hub-native-roster']; cas = ('edge',); roles = ('member-a','member-b','outsider'); kinds = ('native',)
    elif suite in ('jupyterhub-sso','jupyter-notebook-sso'):
        roster = ['--hub-sso-roster']; cas=('identity','edge')
        roles = ('member-a','outsider') if suite=='jupyter-notebook-sso' else ('member-a','member-b','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'jupyterhub':
        roster = ['--hub-roster']; cas = ('identity','edge'); roles = ('member-a','member-b','outsider'); kinds = ('issuer','mailbox','native')
    elif suite == 'grafana-sso':
        roster = ['--grafana-sso-roster','dashmaint','dashviewer']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'grafana-direct':
        roster = ['--grafana-native-roster','dashmaint','dashviewer']; cas = ('edge',); roles = ('owner','reader'); kinds = ('native',)
    elif suite == 'grafana':
        roster = ['--grafana-roster','dashmaint','dashviewer']; cas = ('identity','edge'); roles = ('owner','reader'); kinds = ('issuer','mailbox','native')
    elif suite == 'alertmanager':
        roster = ['--alertmanager-excluded','alertsvisitor']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite in ('prometheus', 'node-exporter-sso', 'crowdsec', 'kopia-sso'):
        roster = ['--prometheus-roster']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'searxng':
        roster = ['--search-roster','searchreader','searchvisitor']
        cas = ('identity','edge'); roles = ('reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'wiki-direct':
        roster=['--wiki-native-roster']; cas=('edge','wikijs'); roles=('member-a','member-b','nonmember'); kinds=('native',)
    elif suite == 'wikijs':
        roster = ['--wiki-roster','handbookalice','handbookbob','handbookvisitor']
        cas = ('identity','edge'); roles = ('member-a','member-b','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'homeassistant-sso':
        roster = ['--home-sso-roster']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'homeassistant-direct':
        roster = []; cas = ('edge',); roles = (); kinds = ()
    elif suite == 'homeassistant':
        roster = []; cas = ('identity','edge'); roles = ('owner',); kinds = ('issuer','mailbox')
    elif suite == 'ntfy':
        roster = ['--ntfy-roster','ntfyreader','ntfyvisitor']
        cas = ('identity','edge'); roles = ('subscriber','visitor'); kinds = ('issuer','token','mailbox')
    elif suite in ('element-direct','livekit-direct'):
        roster=[]; cas=('edge',); roles=('member-a','member-b','nonmember'); kinds=('native',)
    elif suite in ('element','element-sso','livekit','livekit-sso'):
        roster = ['--element-roster','chatalice','chatbob','chatvisitor']
        cas = ('identity','edge'); roles = ('member-a','member-b','nonmember'); kinds = ('issuer','mailbox')
    else: raise ValueError('unknown site fixture')
    return native_only, roster, cas, roles, kinds


def expected_handoff(suite, *, metrics_workload=False, lane_review=False):
    native_only, _, cas, roles, kinds = fixture_inputs(suite)
    expected = {f'{r}-{k}' for r in roles for k in kinds} | {f'{n}-ca.pem' for n in cas}
    if not native_only: expected.add('mail-ca.pem')
    if suite.startswith('localmail'): expected.add('envelope-result')
    if metrics_workload: expected.add('metrics-baseline')
    if suite == 'donetick-stock': expected.update(('chore-origin', 'chore-site-id'))
    extra = {'element-sso':'element-sub', 'firefly-sso':'finance-sub',
             'erpnext-sso':'erp-owner-name', 'forgejo-sso':'forgejo-subs', 'grafana-sso':'grafana-subs',
             'homeassistant-sso':'home-ids', 'jupyterhub-sso':'hub-subject', 'mastodon-sso':'social-bindings',
             'jellyfin-sso':'media-subjects', 'jellyfin-case-sso':'media-subjects', 'ntfy':'publisher'}
    if suite in extra: expected.add(extra[suite])
    if lane_review:
        if suite!='element-sso': raise ValueError('review requires Element SSO')
        expected.add('forgejo-subs')
        expected.update('fj-'+name for name in expected_handoff('forgejo-sso') if name.endswith(('-issuer','-mailbox')))
    return expected


def accept_item(directory, expected, line):
    # Neither an unrecognized filename nor the payload belongs in an exception or log.
    fields = line.split(b' ')
    if len(fields) != 3 or fields[0] != b'ITEM' or not fields[1].isascii():
        raise ValueError('invalid guest fixture item')
    name = fields[1].decode('ascii')
    if name not in expected:
        raise ValueError('unexpected or duplicate guest fixture item')
    data = base64.b64decode(fields[2], validate=True)
    with (directory/name).open('xb') as f:
        f.write(data)
    expected.remove(name)


def install_site_trust(directory, cas):
    nss = directory/'.pki/nssdb'; nss.mkdir(parents=True)
    sp.run(['certutil','-N','-d',f'sql:{nss}','--empty-password'],check=True)
    for name in cas:
        sp.run(['certutil','-A','-d',f'sql:{nss}','-t','C,,','-n',name,'-i',directory/f'{name}-ca.pem'],check=True)
    modern_nss = directory/'.local/share/pki/nssdb'
    modern_nss.parent.mkdir(parents=True)
    modern_nss.symlink_to(nss, target_is_directory=True)


@contextlib.contextmanager
def fixture(root, scratch, suite='seafile', *, metrics_workload=False, social_trace=False, board_trace=False,
            social_phone_trace=False, managed_direct_leaf=False, direct_crl=None, direct_pin=None, memory_trial=None, search_web=False,
            workplace_peer=None, workplace_client=False, search_connector=None, search_accounts=False, search_channel=None,
            lane_review=False, workplace_site=False, workplace_session=None, retain_workplace_site=False, reader_pin=None):
    if reader_pin is not None and (suite!='donetick-direct' or managed_direct_leaf or workplace_client):
        raise ValueError('the small reader accepts only issuer-free DoneTick without leaf custody')
    if retain_workplace_site:
        meta = Path(scratch).lstat()
        if (not workplace_site or workplace_session is None or meta.st_uid != os.getuid()
                or not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o077
                or os.path.lexists(Path(scratch)/'services.raw')):
            raise ValueError('cold retention requires an exclusive private Workplace run')
    if workplace_session is not None and not (workplace_site and callable(workplace_session) and search_channel is not None
                                               and workplace_peer is not None):
        raise ValueError('private paired Workplace session required')
    if workplace_site and not (search_accounts and search_web and suite=='searxng' and not lane_review):
        raise ValueError('integrated Workplace requires isolated search and account controls')
    if lane_review and (suite!='element-sso' or not workplace_client or workplace_peer is not None):
        raise ValueError('expected isolated review commissioning diagnostic')
    if search_channel is not None and not (search_accounts and workplace_peer is not None and callable(search_channel)):
        raise ValueError('paired search needs a private grant consumer')
    if search_accounts and (suite!='searxng' or not search_web or search_connector is None):
        raise ValueError('search grants require the isolated native search profile')
    if search_connector is not None and not search_web:
        raise ValueError('search connector outside real search fixture')
    if workplace_client and (suite not in ('planka-sso','element-sso','forgejo-sso','localmail-sso','seafile-sso','homeassistant-sso','jupyterhub-sso','sogo','mastodon-sso','jellyfin-sso','wikijs','grafana-direct','firefly-direct','donetick-direct') or board_trace):
        raise ValueError('expected an isolated native client run')
    elastic = search_web or workplace_client or managed_direct_leaf
    if workplace_peer is not None:
        allowed_peer = search_web or (workplace_client and suite=='planka-sso')
        if (not allowed_peer or managed_direct_leaf or not isinstance(workplace_peer, socket.socket)
                or workplace_peer.family != socket.AF_UNIX or workplace_peer.type != socket.SOCK_STREAM
                or workplace_peer.getsockname() or workplace_peer.getpeername()):
            raise ValueError('workplace peer requires a private socketpair and a scoped search or board profile')
    if search_web and (suite != 'searxng' or os.environ.get('SSLKEYLOGFILE')):
        raise ValueError('search link requires the dedicated disposable SSO fixture without key logging')
    if memory_trial is not None:
        from virtio_mem import Trial, host_available
        if suite != 'prometheus' or not isinstance(memory_trial, Trial):
            raise ValueError('virtio-mem is opt-in for the private Prometheus fixture only')
    if managed_direct_leaf:
        if (suite != 'donetick-stock' or os.environ.get('SSLKEYLOGFILE') or direct_crl is None or direct_pin is None):
            raise ValueError('the managed direct leaf requires pinned DoneTick stock, a CRL and no TLS key logging')
    elif direct_crl is not None or direct_pin is not None:
        raise ValueError('unexpected direct leaf inputs')
    if social_trace and suite!='mastodon-direct' and not (suite=='mastodon-sso' and workplace_client):
        raise ValueError('social trace requires generated direct or disposable native Mastodon')
    if social_phone_trace and (social_trace or suite not in ('mastodon-direct','mastodon-sso')):
        raise ValueError('phone trace requires a generated Mastodon phone fixture')
    if board_trace and suite != 'planka-sso': raise ValueError('board trace requires board SSO')
    if metrics_workload and suite != 'grafana': raise ValueError('metrics workload requires the Grafana roster')
    office_trace = suite in ('onlyoffice-direct', 'onlyoffice-sso')
    native_only, roster, cas, roles, kinds = fixture_inputs(suite)
    if lane_review: roster=['--lane-review-roster','--decline-qbittorrent-notice']
    if workplace_site: roster=['--workplace-roster','--decline-qbittorrent-notice']
    os.umask(0o077)
    with (vm_slot(exclusive=reader_pin is not None), tempfile.TemporaryDirectory(prefix='pw-site-', dir=scratch) as work,
          tempfile.TemporaryDirectory(prefix='p0-pw-', dir='/dev/shm') as private, contextlib.ExitStack() as edge):
        tls_port, edge_args, edge_fds = 443, [], ()
        mem_host = mem_guest = None
        memory_args = ['-m','16384']
        memory_port = []
        probe = HERE/'guest.sh'
        public_credentials = None
        imports = ()
        if suite == 'donetick-stock':
            public_credentials = {'p0-direct-database': (HERE.parents[1]/'full_stack/database_probe.py').read_bytes()}
            imports = ('p0-direct-database',)
        elif suite.startswith('localmail'):
            public_credentials = {'p0-mail-envelope-test': (HERE.parent/'mailserver'/'envelope.py').read_bytes()}
            imports = ('p0-mail-envelope-test',)
            if workplace_client:
                wp = HERE.parents[2]/'workplace'
                public_credentials.update({'p0-submission':(wp/'clients/submission.py').read_bytes(),
                                           'p0-native-delivery':(wp/'tests/delivery.py').read_bytes()})
                imports = tuple(public_credentials)
        elif suite in ('mastodon','mastodon-direct'):
            public_credentials = {'p0-social-people': (HERE.parent/'mastodon'/'people.rb').read_bytes()}
            imports = ('p0-social-people',)
        elif suite in ('grafana','grafana-direct'):
            imports = ('p0-commission-v1',)
            if workplace_client:
                public_credentials={'p0-dashboard-grants':(HERE.parents[2]/'workplace/tests/dashboard_grants.py').read_bytes()}
                imports += ('p0-dashboard-grants',)
        if memory_trial is not None:
            policy = memory_trial.policy
            if host_available() < policy.base + policy.reserve:
                raise RuntimeError('host cannot admit the scoped virtio-mem base and reserve')
            memory_args = policy.arguments()
            mem_host,mem_guest = map(edge.enter_context,socket.socketpair())
            memory_port = ['-device','virtio-serial-pci',
                           '-chardev',f'socket,id=memprobe,fd={mem_guest.fileno()}',
                           '-device','virtserialport,chardev=memprobe,name=net.p0.memory-test']
            edge_fds = (mem_guest.fileno(),)
            probe = Path(private)/'memory-observer'
            probe.write_bytes((HERE/'guest.sh').read_bytes() +
                              b'\n/usr/bin/python3 -IB "$CREDENTIALS_DIRECTORY/p0-virtio-mem-probe"\n')
            public_credentials = {'p0-virtio-mem-probe': (HERE.parent/'keycloak'/'virtio-mem-guest.py').read_bytes()}
            imports = ('p0-virtio-mem-probe',)
        host_link = None
        if elastic:
            sys.path.insert(0, str(HERE.parents[1]/'full_stack'))
            from elastic_memory import Controller, full_policy, guest_args
            mem_host, mem_guest = map(edge.enter_context, socket.socketpair())
            memory_args = full_policy(8).arguments()
            # guest_args creates the shared virtio serial controller before the search port.
            memory_port = guest_args(mem_guest.fileno())
            edge_fds = (mem_guest.fileno(),)
        if search_web:
            from search_link import PORT
            search_host, search_guest = map(edge.enter_context, socket.socketpair())
            edge_fds += (search_guest.fileno(),)
            edge_args = ['-chardev',f'socket,id=search,fd={search_guest.fileno()}',
                         '-device',f'virtserialport,chardev=search,name={PORT}']
        if workplace_peer is not None:
            if public_credentials or imports: raise ValueError('peer credential conflict')
            edge_fds += (workplace_peer.fileno(),)
            edge_args += ['-netdev',f'socket,id=workplace,fd={workplace_peer.fileno()}',
                          '-device','virtio-net-pci,netdev=workplace,mac=52:54:00:50:00:03']
            public_credentials = {'p0-workplace-peer': b'link-v1\n'}
            imports = ('p0-workplace-peer',)
        if search_accounts:
            if public_credentials and set(public_credentials)!={'p0-workplace-peer'}:
                raise ValueError('search grant credential conflict')
            public_credentials={**(public_credentials or {}),
                'p0-search-grants':(HERE.parents[2]/'workplace/tests/search_grants.py').read_bytes()}
            imports+=('p0-commission-v1','p0-search-grants')
            if search_channel is not None:
                broker,endpoint=map(edge.enter_context,socket.socketpair())
                edge_fds+=(endpoint.fileno(),)
                edge_args+=['-chardev',f'socket,id=grants,fd={endpoint.fileno()}',
                            '-device','virtserialport,chardev=grants,name=net.p0.search-grants']
        if workplace_session is not None:
            cases,case_guest=map(edge.enter_context,socket.socketpair())
            edge_fds+=(case_guest.fileno(),)
            edge_args+=['-chardev',f'socket,id=cases,fd={case_guest.fileno()}',
                        '-device','virtserialport,chardev=cases,name=net.p0.workplace-cases']
            probe = Path(private)/'workplace-observer'
            probe.write_text(embed_database_probe((HERE/'guest.sh').read_text()))
            case_inputs = workplace_case_inputs()
            public_credentials.update(case_inputs)
            imports+=tuple(case_inputs)
        if reader_pin is not None:
            image_fd = edge.enter_context(_leased_image(root,reader_pin))
            root = Path(f'/proc/self/fd/{image_fd}')
            edge_fds += (image_fd,)
        if managed_direct_leaf:
            image_fd = edge.enter_context(direct_image(root, direct_pin))
            root = Path(f'/proc/self/fd/{image_fd}')
            sys.path.insert(0, str(IMAGE/'domain'))
            from leaf_link import exchange, provision
            from certificates import verified_leaf
            from verify import verify_edge
            # Validate the specific direct CRL partition before commissioning.
            chain, key, approved = verified_leaf(profile='direct')
            del key
            runpy.run_path(str(HERE/'domain_crl.py'))['checked_snapshot'](Path(private), chain, direct_crl, profile='direct')
            del chain
            host_end, guest_end = socket.socketpair()
            host_link, guest_link = edge.enter_context(host_end), edge.enter_context(guest_end)
            host_link.settimeout(120)
            edge_fds += (guest_link.fileno(), image_fd)
            edge_args = ['-chardev',f'socket,id=leaf,fd={guest_link.fileno()}',
                         '-device','virtserialport,chardev=leaf,name=net.datamancy.leaf']
            tls_port = 8443
        disk = Path(work) / 'site.raw'
        with disk.open('xb') as f:
            f.truncate((128 if workplace_site else 48) << 30)
        sp.run(['/usr/sbin/mke2fs', '-q', '-F', '-m', '0', '-L', 'P0SITE', '-t', 'ext4', disk], check=True)
        p = Path(private)
        (p/'notice').write_text('Disposable browser test site.\n')
        sp.run([IMAGE/'build-profile.sh','policy','--owner-login','labowner','--owner-email','labowner@p0.invalid',
                '--planka-notice',p/'notice',*([] if native_only else ['--private-owner-mail']),*roster,'--smbios',p/'policy'], check=True)
        varsfile = Path(work) / 'vars.fd'
        shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd', varsfile)
        web, mail = unused_port(), unused_port()
        while web == mail:
            mail = unused_port()
        mail_forward = '' if native_only else f',hostfwd=tcp:127.0.0.1:{mail}-10.0.2.15:2993'
        handoff, qmp = p/'wire', p/'qmp'
        args = ['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host','-smp','6',*memory_args,
                '-display','none','-monitor','none','-serial','stdio','-serial',f'file:{handoff}',
                '-qmp',f'unix:{qmp},server=on,wait=off','-nic',f'user,model=virtio-net-pci,mac=52:54:00:70:00:01,restrict=on,hostfwd=tcp:127.0.0.1:{web}-10.0.2.15:{tls_port}{mail_forward}',
                *memory_port,*edge_args,
                '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd','-drive',f'if=pflash,format=raw,file={varsfile}',
                '-drive',f'if=none,id=p0-root,format=qcow2,readonly=on,file={root}',
                '-device','virtio-blk-pci,drive=p0-root,bootindex=1',
                '-drive',f'if=virtio,format=raw,file={disk}',
                '-smbios',(p/'policy').read_text().strip(), *diagnostics(suite, probe, 5400 if workplace_site else 1200 if memory_trial is not None else 900, independent=True, observer_uart=True,
                    public_credentials=public_credentials, import_credentials=imports,
                    observer_args=('metrics',) if metrics_workload else ('stock-phone-trace',) if social_phone_trace else ('trace',) if social_trace or board_trace or office_trace else ())]
        if suite.startswith('livekit'):
            # The harness attaches a real, isolated /30 tap. The guest owns its own
            # media address/listener; no ICE candidate or WebRTC API is rewritten.
            start = args.index('-smbios') + 2
            args[start:] = ['-netdev','tap,id=rtclan,ifname=rtcpeer,script=no,downscript=no',
                '-device','virtio-net-pci,netdev=rtclan,mac=02:00:00:52:54:02',
                *diagnostics('element-direct' if native_only else 'element', HERE/'guest.sh', 900, independent=True, observer_uart=True,
                    public_credentials={'p0-rtc-lan-v1': b'v1 02:00:00:52:54:02 172.31.251.2/30\n'})]
        if sum(len(v.encode())+1 for v in args if v.startswith('type=11,')) > 65525:
            raise RuntimeError('combined observer inputs exceed SMBIOS capacity')
        started = time.monotonic()
        proc = sp.Popen(args, stdin=sp.DEVNULL, stdout=sp.PIPE, pass_fds=edge_fds)
        controller = None
        if search_web: search_guest.close()
        if search_channel is not None: endpoint.close()
        if workplace_session is not None: case_guest.close()
        if elastic:
            memory_log = Path(scratch)/(Path(work).name + '.memory.jsonl')
            controller = Controller(8, memory_log, qmp, mem_host, proc.terminate)
        if host_link is not None: guest_link.close()
        if mem_guest is not None: mem_guest.close()
        boot_seen = set()
        console_reader = threading.Thread(target=observe_boot, args=(proc.stdout, boot_seen), daemon=True)
        console_reader.start()
        forge_witness = None
        completed = False
        waiting = None
        reported_jobs = 0
        try:
            if controller is not None: controller.start()
            print(f'Commissioning disposable {suite} VM', flush=True)
            while time.monotonic()-started < (2100 if workplace_site else 900) and proc.poll() is None:
                wire = handoff.read_bytes() if handoff.exists() else b''
                if len(wire) > 65536:
                    raise RuntimeError('oversized VM handoff')
                matches = re.findall(rb'^P0-WAIT (no-jobs|p0[-.a-z0-9]+(?: p0[-.a-z0-9]+){0,11})\r?$', wire, re.M)
                if matches and matches[-1] != waiting:
                    waiting = matches[-1]
                    print('VM waiting for: ' + waiting.decode('ascii'), flush=True)
                if suite == 'homeassistant-sso':
                    jobs = re.findall(rb'^P0-HA-JOB ([0-9]{1,4}) (identity-realm-init|identity-db-finalize|keycloak|caddy|auth-gateway|homeassistant) (dead|start-pre|start|start-post|running|exited|failed|auto-restart|unknown)\r?$', wire, re.M)
                    for stamp, role, state in jobs[reported_jobs:]:
                        print(f'HA commissioning {int(stamp)}s {role.decode()}: {state.decode()}', flush=True)
                    reported_jobs = len(jobs)
                if b'FAILED ' in wire:
                    reason = re.search(rb'FAILED (line [0-9]+|p0[-.a-z0-9 ]+)\r?\n', wire)
                    raise RuntimeError('guest fixture failed: ' + (reason[1].decode() if reason else 'observer error'))
                ready = wire.find(b'\nREADY\n')
                if ready >= 0:
                    wire = wire[:ready+len(b'\nREADY\n')]
                    break
                time.sleep(1)
            else:
                status = proc.poll()
                if status is not None:
                    raise RuntimeError(f'VM exited before qualification handoff (status {status})')
                phase = 'observer started' if b'\nP0-OBSERVER-STARTED\n' in wire else 'no observer marker'
                boot = ','.join(sorted(boot_seen.copy())) or 'no console witness'
                raise RuntimeError(f'VM failed to commission before deadline ({phase}; {boot})')
            expected = expected_handoff(suite, metrics_workload=metrics_workload, lane_review=lane_review)
            if suite=='grafana-direct' and workplace_client:
                expected.add('dashboard-grants')
            if search_accounts and search_channel is None: expected.add('search-grants')
            if workplace_session is not None:
                if wire.split(b'ITEM ', 1)[0].splitlines().count(b'P0-WORKPLACE-DATABASES') != 1:
                    raise RuntimeError('missing integrated database readiness witness')
                print('Workplace database bindings verified', flush=True)
                expected.update(('seafile-ca.pem','finance-ingress-ca.pem','sogo-ca.pem'))
            # Firmware can write ANSI terminal initialization to the second UART before Linux.
            payload = wire[wire.index(b'ITEM '):]
            for line in payload.splitlines()[:-1]:
                accept_item(p, expected, line)
            if expected:
                raise ValueError('incomplete guest fixture')
            if lane_review:
                forge=p/'forgejo'
                forge.mkdir(mode=0o700)
                for name in expected_handoff('forgejo-sso'):
                    if name.endswith('-ca.pem'): shutil.copyfile(p/name,forge/name)
                    else: (p/(name if name=='forgejo-subs' else 'fj-'+name)).rename(forge/name)
            if suite == 'forgejo-sso' or lane_review:
                forge_witness = handoff.open('rb'); forge_witness.seek(len(wire))
            if suite not in ('element-sso','kopia-sso') and not (social_trace or board_trace or office_trace or social_phone_trace): handoff.unlink()
            if host_link is not None:
                exchange(host_link,b'DIRECT1')
                chain,key,fingerprint = verified_leaf(profile='direct')
                if fingerprint != approved: raise ValueError('verified direct leaf changed during commissioning')
                provision(host_link,chain,key)
                del chain,key
                verify_edge(web,ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt'),
                            fingerprint,profile='direct')
            else:
                # Chromium uses the NSS user database; do not change the host user's trust store.
                install_site_trust(p, cas)
            print(f'VM ready ({time.monotonic()-started:.1f}s)', flush=True)
            if memory_trial is not None:
                memory_trial.attach(qmp, mem_host)
            try:
                env = {**os.environ, 'HOME':private, 'PW_SITE':private,'PW_WEB_PORT':str(web),'PW_MAIL_PORT':str(mail)}
                if managed_direct_leaf:
                    env.update(PW_REAL_DOMAIN='yes', PW_DOMAIN_CRL=str(p/'issuer-crl.json'))
                if suite.startswith('livekit'): env['PW_LIVEKIT_MODE']='direct' if native_only else 'sso'
                if suite=='wiki-direct': env['PW_WIKI_MODE']='direct'
                if suite in ('sogo-sso','localmail-sso'): env['PW_SOGO_MODE']='sso'
                if suite=='localmail-sso': env['PW_SOGO_DELIVERY']='sso'
                if suite in ('seafile-direct','seafile-sso'): env['PW_FILES_MODE'] = suite.removeprefix('seafile-')
                if controller is not None: controller.check()
                if search_web:
                    from search_link import diagnostic
                    with (search_connector or diagnostic)(search_host, p):
                        if search_channel is not None: search_channel(broker)
                        if workplace_session is not None:
                            from shared_vm import Session
                            workplace_session(Session(cases,private,web,mail))
                        yield env
                else:
                    yield env
            finally:
                if office_trace:
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(4096)
                    lines = [line for line in result.splitlines()
                             if re.fullmatch(rb'OFFICE-OBS (?:callback|tls|converter|storage|ledger) [a-z0-9 -]{1,130}',line)]
                    for line in sorted(set(lines))[-12:]: print(line.decode(),flush=True)
                if board_trace:
                    time.sleep(2)
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(300)
                    for line in result.splitlines():
                        if re.fullmatch(rb'BOARD-OIDC [A-Za-z0-9 -]{1,120}',line): print(line.decode(),flush=True)
                if social_trace:
                    if suite=='mastodon-sso': time.sleep(3)  # bounded guest log classification interval
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(1600)
                    for line in result.splitlines():
                        if re.fullmatch(rb'SOCIAL-ERROR [ A-Za-z0-9:/_.-]{1,1100}',line):
                            print(line.decode(),flush=True)
                if social_phone_trace:
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(4096)
                    for line in result.splitlines():
                        if re.fullmatch(rb'SOCIAL-PHONE (?:authorize|token|verify|home) [1-5][0-9]{2}',line):
                            print(line.decode('ascii'),flush=True)
            if forge_witness is not None:
                marker = b''
                for _ in range(12):
                    marker += forge_witness.readline(64)
                    if marker.endswith(b'\n') or len(marker) > 64: break
                    time.sleep(1)
                result = re.fullmatch(rb'FORGEJO-RETURNED ([1-9][0-9]{0,18})\n',marker)
                if not result: raise RuntimeError('missing two-login, subject-bound Forgejo native row witness')
                print('Forgejo returning non-admin native ID:',int(result[1]),flush=True)
            if suite == 'kopia-sso':
                expected_id = (p/'kopia-receipt-id').read_text().strip().encode('ascii')
                if not re.fullmatch(rb'[a-f0-9]{32}',expected_id): raise RuntimeError('invalid browser receipt ID')
                for _ in range(40):
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); trailer=f.read(160)
                    result=re.fullmatch(rb'KOPIA-VERIFIED ([a-f0-9]{32}) ([a-f0-9]{64})\n',trailer)
                    if result and result[1]==expected_id:
                        print('Kopia independent snapshot and repository digest:',result[2].decode(),flush=True)
                        break
                    if trailer.startswith(b'FAILED '): raise RuntimeError('native Kopia readback failed')
                    time.sleep(1)
                else: raise RuntimeError('missing native Kopia readback')
            if suite == 'element-sso':
                for _ in range(12):
                    if handoff.read_bytes().endswith(b'\nMAS-LINKED\n'): break
                    time.sleep(1)
                else: raise RuntimeError('missing read-only MAS upstream subject witness')
                print('MAS: non-admin link matches commissioned issuer subject',flush=True)
            completed = True
        finally:
            if forge_witness is not None: forge_witness.close()
            # Mastodon's worker and database can stop in sequence. Each unit
            # has a 120 s systemd stop budget; allow both plus shutdown IO.
            social = suite.startswith('mastodon')
            if host_link is not None: host_link.close()
            try:
                if controller is not None: controller.stop()
            finally:
                stop_failure = stop_vm(proc, qmp, timeout=360 if workplace_site else 260 if social else 120)
            console_reader.join(timeout=5)
            if not console_reader.is_alive():
                proc.stdout.close()
            if stop_failure and social:
                phases = sorted(k for k in boot_seen.copy()
                                if k.startswith(('stopping-', 'stopped-')) or k in {'site-unmounted', 'power-off'})
                print('VM shutdown observation: ' + (','.join(phases) or 'no shutdown witness'), flush=True)
            if stop_failure is not None:
                raise RuntimeError('disposable VM did not exit cleanly: ' + stop_failure)
            if completed and controller is not None: controller.check_finished()
            if suite == 'donetick-stock':
                report = stopped_site(disk, audit=completed, direct=True)
                if completed:
                    print('Stopped DoneTick site: clean ext4, SQLite inventory', report, flush=True)
            if completed and retain_workplace_site:
                # Keep just the stopped synthetic disk. No credential handoff,
                # browser profile, volatile socket or OVMF state is transferred.
                disk.chmod(0o600)
                with disk.open('rb') as handle:
                    os.fsync(handle.fileno())
                os.link(disk, Path(scratch)/'services.raw', follow_symlinks=False)
                disk.unlink()
            print('VM teardown: clean exit' if completed else 'VM teardown after failure: clean exit', flush=True)

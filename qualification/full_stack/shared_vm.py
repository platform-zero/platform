"""One private, commissioned Debian site per context. No host command channel."""
import json
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import runpy
import secrets
import select
import shutil
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import threading
import time
import uuid

from catalog import JOURNEYS, case_roster, required_cases
from pair import CaseFailure, FixtureConflict
from failure_steps import HA_HANDOFF, QBT_GUEST, BOARD_SETUP
from terminal_transport import assert_closed, remove_nics, RESTRICTED, RTC
from boot_progress import DIAG, UNITS, Timeline

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(JOURNEYS/'seafile'))
from disposable_vm import (FIRMWARE, IMAGE, accept_item, diagnostics, embed_database_probe, expected_handoff, fixture_inputs,
                install_site_trust, observe_boot, stop_vm, stopped_site, unused_port, vm_slot,
                PRIVATE_SSO_IMAGES, reviewed_leaf_image)

RAM = 32768  # MiB, without modifying any unit's memory limit
MIN_HOST_AVAILABLE_MIB = RAM + 8 * 1024  # Guest allocation plus host/client overhead.
DISK = 160 * 1024  # MiB per site, never keep two active site disks


def admit(scratch, *, elastic=False):
    disk = shutil.disk_usage(scratch).free // 1048576
    if elastic:
        # This profile does not reserve the maximum up front. The controller
        # checks live host headroom before each additional request instead.
        if disk < DISK + 10240 + 8192:
            raise RuntimeError(f'host cannot admit elastic site (available MiB disk={disk})')
        return
    mem = int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines()
                   if l.startswith('MemAvailable:'))) // 1024
    if mem < MIN_HOST_AVAILABLE_MIB or disk < DISK + 10240 + 8192:
        raise RuntimeError(f'host cannot admit full site (available MiB memory={mem}, disk={disk})')


def verify_private_lan():
    # Read from this network namespace, not /sys/class/net (which may
    # still be mounted for the parent namespace after unshare -n).
    devices = json.loads(sp.check_output(['ip','-d','-j','addr','show']))
    if {d['ifname'] for d in devices} != {'lo','rtcpeer'}:
        raise RuntimeError('need an isolated loopback and RTC tap only')
    tap = next(d for d in devices if d['ifname']=='rtcpeer')
    ips = [(a['local'],a['prefixlen']) for a in tap['addr_info'] if a['family']=='inet']
    link = tap.get('linkinfo', {})
    if (ips != [('172.31.251.1',30)] or 'UP' not in tap['flags'] or
            link.get('info_kind') != 'tun' or link.get('info_data', {}).get('type') != 'tap'):
        raise RuntimeError('incorrect RTC tap configuration')
    for family in ('-4','-6'):
        if sp.check_output(['ip',family,'route','show','table','all','default']).strip():
            raise RuntimeError('unexpected uplink route')


def observer(path, suites, *, disjoint=False, files=False, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False, domain_direct=False, owner_empty=False, external_fixtures=False):
    scoped = (JOURNEYS/'seafile/guest.sh').read_text()
    text = (HERE/'observer.sh').read_text()
    if text.count('@FULL_BOOT_UNITS@') != 1 or text.count('@FULL_PROFILE_CHECK@') != 1:
        raise ValueError('missing boot observation vocabulary')
    if type(owner_empty) is not bool:
        raise ValueError('invalid owner observer choice')
    if owner_empty:
        if suites or any((domain_direct, disjoint, files, social, importer, operators, board, desk, chore, home, terminal, media)):
            raise ValueError('owner observer cannot dispatch or select fixtures')
        mode = 'owner-empty'
        policy = ('[[ $(/usr/libexec/p0/site-commission profile "$site" /usr/share/p0/site-policy.list) '
                  '== operator-only-sso-v1 ]] || exit 1')
    elif domain_direct:
        mode = 'direct'
        if suites: raise ValueError('DoneTick direct boot cannot dispatch SSO suites')
        policy = ('grep -Fxq chore-native-roster /usr/share/p0/site-policy.list\n'
                  '[[ $(/usr/libexec/p0/site-commission value "$site" chore-roster) == enrolled && '
                  '$(/usr/libexec/p0/site-commission value "$site" owner-mail) == off ]]')
    else:
        mode = 'sso'
        policy = ('grep -Fxq full-stack-sso-roster /usr/share/p0/site-policy.list\n'
                  '[[ $(/usr/libexec/p0/site-commission value "$site" full-stack-sso-roster) == enrolled && '
                  '$(/usr/libexec/p0/site-commission value "$site" qbt-fixture) == off ]]')
    if external_fixtures:
        if mode != 'sso' or not media:
            raise ValueError('external fixtures require the media roster')
        # The bind mounts are private to preparation. The independent observer
        # must inspect the same verified policy, not the underlying OWNER1 marker.
        original = '/usr/share/p0/site-policy.list'
        external = '/run/p0-qualification/templates/site-policy.list'
        policy = policy.replace(original, external)
        scoped = scoped.replace(original, external)
    extra = ''
    if owner_empty:
        # Pre-login witnesses use the same read-only psql helper, but never
        # ship in a lab, Direct or Workplace observer.
        extra = (HERE/'owner_prelogin.py').read_text()
        if 'END_PUBLIC_DATABASE_PROBE' in extra or 'def prelogin(' not in extra:
            raise ValueError('invalid owner witness framing')
        extra += """
refused = prelogin(postgres, Path('/var/lib/p0'))
if refused:
    print('FULL-FAIL '+refused, flush=True)
    sys.exit(1)
"""
    policy += embed_database_probe(f"\npython3 -IB - {mode} >&3 2>/dev/null <<'END_PUBLIC_DATABASE_PROBE' || exit 1\n"
                                   f"raise SystemExit(1)  # @DATABASE_PROBE@\n{extra}END_PUBLIC_DATABASE_PROBE")
    text = text.replace('@FULL_BOOT_UNITS@',' '.join(UNITS)).replace('@FULL_PROFILE_CHECK@', policy)
    probe = (HERE/'grafana_probe.py').read_text()
    if ('END_PUBLIC_GRAFANA_SAMPLE' in probe or text.count('@FULL_GRAFANA_INDEX@') != 1 or
            text.count('@FULL_GRAFANA_PROBE@') != 1): raise ValueError('invalid boot probe framing')
    text = text.replace('@FULL_GRAFANA_INDEX@',str(UNITS.index('p0v3-vm-grafana.service')))
    text = text.replace('@FULL_GRAFANA_PROBE@',probe.rstrip('\n'))
    if not suites:
        # Boot-only supervision: no case protocol and no credential handoffs.
        path.write_text(text + '\nexit 0\n'); return
    delimiter = 'END_PUBLIC_P0_SCOPED_OBSERVER'
    if delimiter in scoped: raise ValueError('observer framing collision')
    text += '\nd=$(mktemp -d /run/p0-full-cases.XXXXXXXX)\ntrap \'rm -rf -- "$d"\' EXIT\nobserver=$d/observer\nexport P0_FULL_CLAIMS=$d/claims\nmkdir -m 700 "$P0_FULL_CLAIMS"\n'
    text += f"cat >\"$observer\" <<'{delimiter}'\n" + scoped.rstrip('\n') + f'\n{delimiter}\n'
    from actions import case_suite
    for i,case in enumerate(required_cases(terminal)):
        suite = case_suite(case,suites.get(case, '-'),home,media)
        roles = ()
        if suite != '-':
            native, _, _, roles, kinds = fixture_inputs(suite)
            if (native or set(kinds) != {'issuer','mailbox'} or not re.fullmatch('[a-z0-9-]+',suite)
                    or not roles or not all(re.fullmatch('[a-z-]+',role) for role in roles)):
                raise ValueError('not an SSO handoff')
        items = sorted(expected_handoff(suite)) if suite != '-' else []
        if not all(re.fullmatch('[a-z0-9.-]+',item) for item in items):
            raise ValueError('invalid handoff filename')
        variant = case_roster(case,disjoint,files,social,importer,operators,board,desk,chore,home,terminal,media)
        text += f"P0_CASE_ROSTER='{variant}' P0_FULL_ROLES='{','.join(roles)}' P0_FULL_ITEMS='{','.join(items)}' next_case {i} {suite}\n"
    path.write_text(text+"printf 'FULL-COMPLETE\\n' >&3\n")


def observer_credentials(suites, terminal, rtc):
    credentials = {'p0-full-actor-check': (HERE/'actor_guard.py').read_bytes()} if suites else {}
    if 'sogo-sso' in suites.values():
        credentials['p0-sogo-drafts'] = (JOURNEYS/'sogo/draft_inventory.py').read_bytes()
    if 'localmail-sso' in suites.values():
        credentials['p0-mail-envelope-test'] = (JOURNEYS/'mailserver/envelope.py').read_bytes()
    if terminal and 'qbt-terminal' in suites.values():
        for key,name in [('p0-qbt-bridge','bridge.py'),('p0-qbt-native-guest','native-guest.py')]:
            credentials[key]=(JOURNEYS/'qbittorrent'/name).read_bytes()
    imports = tuple(credentials)
    if rtc:
        credentials['p0-rtc-lan-v1'] = b'v1 02:00:00:52:54:02 172.31.251.2/30\n'
    return credentials, imports


def matches_receipt(path, expected):
    """Compare a short, private browser receipt without following a replacement."""
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
            before = os.fstat(f.fileno())
            return (stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600 and
                    before.st_uid == os.getuid() and before.st_nlink == 1 and before.st_size == len(expected) and
                    f.read(len(expected)+1) == expected and os.path.samestat(before, path.lstat()) and
                    before.st_ctime_ns == os.fstat(f.fileno()).st_ctime_ns)
    except OSError:
        return False


class Session:
    def __init__(self, sock, private, web, mail, timeline=None):
        self.sock, self.private, self.web, self.mail = sock, private, web, mail
        self.timeline = timeline
        self.pending = b''
        self.usable = True
        self.public_edge = None

    def line(self, until, *, boot=False):
        while b'\n' not in self.pending:
            remaining = until-time.monotonic()
            if remaining <= 0:
                self.usable=False
                raise RuntimeError('private observer timeout')
            if boot and self.timeline is not None: self.timeline.waiting()
            try:
                if not select.select([self.sock],[],[],min(remaining,5) if boot else remaining)[0]:
                    continue
                data = self.sock.recv(8192)
            except (OSError, ValueError):
                self.usable=False
                raise RuntimeError('observer receive failed') from None
            if not data or len(self.pending)+len(data)>65536:
                self.usable=False
                raise RuntimeError('invalid observer framing')
            self.pending += data
        line,self.pending=self.pending.split(b'\n',1)
        return line.rstrip(b'\r')

    def ready(self):
        until=time.monotonic()+2260
        while self.line(until,boot=True)!=b'FULL-START': pass  # discard firmware output, never log it
        if self.timeline is not None: self.timeline.event('observer-online')
        samples=diagnostics_count=probe_count=0
        while True:
            line=self.line(until,boot=True)
            if line.startswith(b'FULL-BOOT '):
                samples+=1
                if self.timeline is None or samples>230: raise RuntimeError('unexpected boot snapshot')
                self.timeline.snapshot(line.removeprefix(b'FULL-BOOT '))
            elif line.startswith(b'FULL-GRAFANA '):
                probe_count+=1
                if self.timeline is None or probe_count>74: raise RuntimeError('unexpected Grafana observation')
                self.timeline.grafana(line.removeprefix(b'FULL-GRAFANA '))
            elif line.startswith(b'FULL-DIAG '):
                category=line.removeprefix(b'FULL-DIAG ').decode('ascii',errors='replace')
                diagnostics_count+=1
                if category not in DIAG or diagnostics_count>12: raise RuntimeError('unexpected boot diagnostic')
                if self.timeline is not None: self.timeline.event('guest-diagnostic',category=category)
                print('Guest startup category:',category,flush=True)
            else: break
        if line.startswith(b'FULL-FAIL '):
            value=line.removeprefix(b'FULL-FAIL ').decode('ascii',errors='replace')
            from database_probe import DATABASES
            database_failures = {'database-'+db for db in (*DATABASES, 'office', 'valkey')}
            reasons = ('observer', 'startup-timeout', 'owner-subject', 'owner-hub', 'owner-social')
            category=value if value in UNITS or value in reasons or value in database_failures else 'unclassified'
            if self.timeline is not None: self.timeline.event('guest-failed',unit_or_reason=category)
            print('FULL-FAIL',category,flush=True)
            raise RuntimeError('guest not ready')
        match=re.fullmatch(rb'FULL-SITE ([a-f0-9-]{36})',line)
        if not match: raise RuntimeError('missing site identity')
        identity=uuid.UUID(match[1].decode())
        if identity.version!=4: raise RuntimeError('not an issued site UUID')
        self.site_id=str(identity)
        if self.timeline is not None: self.timeline.event('guest-ready')

    def advance(self,index,run):
        if not self.usable or self.line(time.monotonic()+30)!=f'FULL-CASE {index}'.encode():
            self.usable=False
            raise RuntimeError('case order differs from guest')
        self.ack(b'run\n' if run else b'skip\n')

    def ack(self, frame):
        if not self.usable:
            raise RuntimeError('observer wire is unavailable')
        try:
            self.sock.sendall(frame)
        except OSError:
            self.usable=False
            raise RuntimeError('observer acknowledgment failed') from None

    @contextmanager
    def terminal_transport(self):
        if not self.terminal or not self.usable or self.terminal_open:
            raise CaseFailure('fixture-handoff')
        self.terminal_open = True  # Never retry an ambiguous detach.
        public_edge=getattr(self,'public_edge',None)
        if public_edge is not None:
            self.domain_stop()
        with ExitStack() as stack:
            step = 'qbt-detach'
            try:
                remove_nics(self.qmp,rtc=self.rtc)
                step = 'qbt-old-forward'
                assert_closed(self.web,self.mail)
                if public_edge is not None: assert_closed(public_edge,self.mail)
                step = 'qbt-host-edge'
                bridge = runpy.run_path(str(JOURNEYS/'qbittorrent/bridge.py'))
                edge = stack.enter_context(bridge['host'](self.cid,4430))
                step = 'qbt-host-mail'
                mail = stack.enter_context(bridge['host'](self.cid,29930))
            except Exception:
                # The guest is still waiting for the case ACK. Drain precisely
                # the terminal case, even when detach succeeded but bridge setup did not.
                self.advance(len(required_cases(True))-1,False)
                raise CaseFailure('fixture-handoff',step) from None
            self.web, self.mail = edge, mail
            yield

    @contextmanager
    def handoff(self,index,suite,*,workplace=False):
        self.advance(index,True)
        # Case-local path is outside evidence, on tmpfs; only exact original
        # human credential files and named public readback inputs are accepted.
        with tempfile.TemporaryDirectory(dir=self.private) as path:
            directory=Path(path); expected=expected_handoff(suite)
            if workplace and suite=='grafana-direct': expected.add('dashboard-grants')
            deadline=time.monotonic()+600; total=0; guest_failed=False; offered=False
            while True:
                line=self.line(deadline); total+=len(line)
                if total>65536: raise RuntimeError('oversized handoff')
                if line.startswith(b'ITEM '):
                    offered=True; accept_item(directory,expected,line)
                elif line==b'READY': break
                elif line.startswith(b'FULL-END '):
                    refusals = {f'FULL-END {index} blocked-owner'.encode():'site-owner',
                                f'FULL-END {index} blocked-first-use'.encode():'shared-first-use'}
                    if not offered and not guest_failed:
                        if line in refusals:
                            raise FixtureConflict(refusals[line])
                        if suite == 'homeassistant-sso':
                            for step in HA_HANDOFF:
                                if line == f'FULL-END {index} {step}'.encode():
                                    raise CaseFailure('fixture-handoff',step)
                        if suite == 'qbt-terminal':
                            for step in QBT_GUEST:
                                if line == f'FULL-END {index} {step}'.encode():
                                    raise CaseFailure('fixture-handoff',step)
                    raise RuntimeError('guest fixture failed before handoff')
                elif line.startswith(b'FAILED '):
                    guest_failed=True  # never include arbitrary guest payloads in evidence
                    if workplace and (match:=re.fullmatch(rb'FAILED line ([1-9][0-9]{0,3})',line)):
                        print('Workplace observer stopped at line',int(match[1]),flush=True)
                elif line not in (b'',b'P0-OBSERVER-STARTED'): raise RuntimeError('unexpected fixture phase')
            if guest_failed or expected: raise RuntimeError('incomplete guest fixture')
            # Public-origin clients use system roots. Only the explicit private
            # HTTPS operator cases still need the individual site's CA.
            private_suites = {'qbt-terminal','grafana-sso','prometheus','node-exporter-sso','kopia-sso','crowdsec'}
            if self.public_edge is None or suite in private_suites:
                install_site_trust(directory,fixture_inputs(suite)[2])
            port = self.web if self.public_edge is None or suite=='qbt-terminal' else self.domain_port
            env={**os.environ,'HOME':path,'PW_SITE':path,'PW_WEB_PORT':str(port),'PW_MAIL_PORT':str(self.mail)}
            env.pop('PW_DOMAIN_CRL',None)
            if self.public_edge is not None:
                env['PW_REAL_DOMAIN']='yes'
                if getattr(self,'ordinary_hairpin',False) and suite!='qbt-terminal':
                    env['PW_ORDINARY_HAIRPIN']='1'
                elif suite in ('element-sso','element'):
                    env['PW_DOMAIN_CRL']=str(self.domain_crl)
            draft = suite == 'sogo-sso' and not workplace
            env.pop('PW_DRAFT_WITNESS', None)
            if draft: env['PW_DRAFT_WITNESS'] = '1'
            client_failure = None
            completed = False
            try:
                yield env
                completed = True
            except CaseFailure as exc:
                # Drain and validate the end frame before reporting a result.
                client_failure = exc
            finally:
                if suite in ('qbt-terminal','planka-sso') and not workplace: self.ack(b'done\n')
                if draft: self.ack(b'done\n' if completed else b'skip\n')
                needs_witness = suite in ('forgejo-sso','element-sso','kopia-sso') or (draft and completed)
                until=time.monotonic()+660
                ok=False; witnessed=False; board_step=None; draft_state=None
                while True:
                    line=self.line(until)
                    if line.startswith(b'FULL-END '):
                        if suite == 'qbt-terminal' and any(line == f'FULL-END {index} {step}'.encode() for step in QBT_GUEST):
                            raise CaseFailure('handoff-close',line.split()[-1].decode('ascii'))
                        ok=line==f'FULL-END {index} ok'.encode(); break
                    if line.startswith(b'FAILED '):
                        guest_failed=True
                        continue
                    if suite=='planka-sso' and line.startswith(b'BOARD-SETUP '):
                        if board_step is not None: raise RuntimeError('duplicate board diagnostic')
                        board_step = next((s for s in BOARD_SETUP if line == f'BOARD-SETUP {s}'.encode()), None)
                        if board_step is None: raise RuntimeError('unrecognized board diagnostic')
                        continue
                    if witnessed: raise RuntimeError('duplicate guest witness')
                    if draft and completed:
                        match = re.fullmatch(rb'SOGO-DRAFT ([1-9][0-9]{0,9}) (single|deleted-unseen|deleted-seen)', line)
                        if not match or int(match[1]) >= 2**32:
                            raise RuntimeError('invalid draft observation')
                        # A well-framed mismatch still needs its FULL-END. Never
                        # log either UID or let a later case consume this frame.
                        if matches_receipt(directory/'draft.uid', match[1]):
                            draft_state = match[2].decode('ascii')
                        witnessed=True
                    elif suite=='forgejo-sso' and re.fullmatch(rb'FORGEJO-RETURNED [1-9][0-9]{0,18}',line): witnessed=True
                    elif suite=='element-sso' and line==b'MAS-LINKED': witnessed=True
                    elif suite=='kopia-sso' and re.fullmatch(rb'KOPIA-VERIFIED [a-f0-9]{32} [a-f0-9]{64}',line):
                        if not matches_receipt(directory/'kopia-receipt-id', line.split()[1]+b'\n'):
                            raise RuntimeError('missing independent guest readback')
                        witnessed=True
                    else: raise RuntimeError('unrecognized observer result')
                if guest_failed or not ok or (needs_witness and not witnessed):
                    if client_failure is not None:
                        # A failed client is not credited even when we know its pre-witness stage.
                        raise client_failure from None
                    if not witnessed and needs_witness:
                        raise CaseFailure('handoff-close','missing-guest-witness') from None
                    raise RuntimeError('missing independent guest readback')
                if draft and completed:
                    if draft_state is None:
                        raise CaseFailure('handoff-close','draft-uid-mismatch')
                    if self.timeline is not None:
                        self.timeline.event('sogo-draft-inventory', state=draft_state)
            if client_failure is not None:
                if board_step and client_failure.args==('client-exit','setup-callback'):
                    raise CaseFailure('client-exit','setup-'+board_step) from None
                raise client_failure


@contextmanager
def fresh(image, number, scratch, suites, *, rtc=False, legacy_boot=False, disjoint=False, files=False, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False, domain=False, gateway=None, crl=None, elastic_base_gib=None, domain_link=None, domain_direct=False, private_pin=None, exclusive=False, fixture_archive=None):
    if fixture_archive is not None and (not media or domain_link is not None or domain_direct or legacy_boot):
        raise ValueError('external fixtures require fresh FULLSSO13 qualification')
    # Infrastructure-only leaf delivery is separate from the scored domain route.
    if domain_direct and (domain_link is None or suites or rtc or legacy_boot or any(
            (disjoint, files, social, importer, operators, board, desk, chore, home, terminal, media))):
        raise ValueError('DoneTick direct boot requires a separate native-only domain image')
    if domain_link is not None and (domain or suites or rtc or (not domain_direct and not home)):
        raise ValueError('infrastructure-only domain link cannot dispatch journeys')
    # Boot the same cumulative commissioning profile for infrastructure-only
    # smoke without attaching any qualification RTC or terminal transport.
    domain_media_boot=domain_link is not None and media and not domain_direct
    if elastic_base_gib is not None and (not media or (not rtc and not domain_media_boot) or legacy_boot):
        raise ValueError('elastic memory requires the cumulative media profile and its reviewed transport')
    if domain != (crl is not None): raise ValueError('real-domain fixture requires one signed leaf CRL')
    if domain and gateway is None:
        if private_pin not in PRIVATE_SSO_IMAGES: raise ValueError('unreviewed private SSO recipient')
    elif private_pin is not None:
        raise ValueError('private SSO image pin outside private diagnostic')
    if domain and not (rtc and media and terminal and not legacy_boot):
        raise ValueError('real-domain suite requires the cumulative RTC and terminal profile')
    if gateway is not None and not domain: raise ValueError('public gateway requires the domain profile')
    if domain and os.environ.get('SSLKEYLOGFILE'): raise ValueError('TLS key logging is not allowed')
    if media and not (terminal or domain_media_boot): raise ValueError('incompatible media profile')
    if terminal and (not home or not rtc or not os.access('/dev/vhost-vsock',os.R_OK|os.W_OK)):
        raise ValueError('terminal transfer requires cumulative profile and private RTC/vsock transport')
    if home and not chore: raise ValueError('incompatible Home Assistant profile')
    if chore and not desk: raise ValueError('incompatible DoneTick profile')
    if desk and not board: raise ValueError('incompatible Desk profile')
    if board and not operators: raise ValueError('incompatible board profile')
    if operators and not importer: raise ValueError('incompatible operator profile')
    if importer and not social: raise ValueError('incompatible importer profile')
    if social and not files: raise ValueError('incompatible social profile')
    if files and not disjoint: raise ValueError('incompatible Files profile')
    if legacy_boot and disjoint: raise ValueError('incompatible fixed site profiles')
    if legacy_boot and suites:
        raise ValueError('draft-only commissioning is for boot diagnostics only')
    with (vm_slot(exclusive=exclusive), tempfile.TemporaryDirectory(dir=scratch,prefix=f'full-{number}-') as work,
          tempfile.TemporaryDirectory(dir='/dev/shm',prefix='p0-full-') as private, ExitStack() as leaf):
        admit(scratch,elastic=elastic_base_gib is not None)
        leaf_args,leaf_fds,public_edge,leaf_host,leaf_guest=[],(),None,None,None
        if domain:
            from domain_mux import split
            from domain_crl import checked_snapshot
            from certificates import verified_leaf
            from leaf_link import exchange, provision
            from verify import verify_edge
            if gateway is None:
                image_fd = leaf.enter_context(reviewed_leaf_image(image,private_pin,profile='sso'))
                image = Path(f'/proc/self/fd/{image_fd}')
                leaf_fds = (image_fd,)
            chain, key, expected_fingerprint=verified_leaf()
            del key
            revocation=checked_snapshot(Path(private),chain,crl)
            del chain
            leaf_host,leaf_guest=map(leaf.enter_context,socket.socketpair())
            leaf_host.settimeout(120)
            leaf_fds+=(leaf_guest.fileno(),)
            leaf_args=['-device','virtio-serial-pci','-chardev',f'socket,id=leaf,fd={leaf_guest.fileno()}',
                       '-device','virtserialport,chardev=leaf,name=net.datamancy.leaf']
        w,p=Path(work),Path(private); disk=w/'site.raw'; qmp=p/'qmp'; vf=w/'vars.fd'
        ram_args=['-m',str(RAM)]; telemetry_args=[]; telemetry_fds=()
        telemetry_host=telemetry_guest=None; memory=None
        if elastic_base_gib is not None:
            from elastic_memory import Controller, full_policy, guest_args
            ram_args=full_policy(elastic_base_gib).arguments()
            telemetry_host,telemetry_guest=map(leaf.enter_context,socket.socketpair())
            telemetry_fds=(telemetry_guest.fileno(),)
            telemetry_args=guest_args(telemetry_guest.fileno(), external_fixtures=fixture_archive is not None)
        if fixture_archive is not None:
            from elastic_memory import guest_args
            if telemetry_guest is None:
                telemetry_args=guest_args(None, external_fixtures=True)
            fd = os.open(fixture_archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            leaf.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 32 << 20 or info.st_size % 512:
                raise ValueError('invalid qualification archive')
            telemetry_fds += (fd,)
            telemetry_args += ['-drive', f'if=none,id=fixtures,format=raw,readonly=on,file=/proc/self/fd/{fd}',
                               '-device', 'virtio-blk-pci,drive=fixtures,serial=p0-qualification']
        # The stopped-site audit requires a private disk even on scratch
        # volumes whose inherited default ACL supersedes the process umask.
        with os.fdopen(os.open(disk, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
            f.truncate(DISK*1048576)
        sp.run(['/usr/sbin/mke2fs','-q','-F','-m','0','-L','P0SITE','-t','ext4',disk],check=True)
        shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd',vf)
        (p/'notice').write_text('Disposable browser test site.\n')
        if domain_direct:
            commissioning = ['--donetick-native-roster','taskdoer','taskvisitor']
        else:
            commissioning = ['--private-owner-mail',
                             '--full-stack-sso' if legacy_boot else ('--full-stack-sso-media' if media else '--full-stack-sso-transfer' if terminal else '--full-stack-sso-home' if home else '--full-stack-sso-chore' if chore else '--full-stack-sso-desk' if desk else '--full-stack-sso-board' if board else '--full-stack-sso-operators' if operators else '--full-stack-sso-importer' if importer else '--full-stack-sso-social' if social else '--full-stack-sso-files' if files else '--full-stack-sso-cases' if disjoint else '--full-stack-sso-mail')]
        sp.run([IMAGE/'build-profile.sh','policy','--owner-login','labowner','--owner-email','labowner@p0.invalid',
                '--planka-notice',p/'notice',*commissioning,'--smbios',p/'policy'],check=True)
        observer(p/'observer',suites,disjoint=disjoint,files=files,social=social,importer=importer,operators=operators,board=board,desk=desk,chore=chore,home=home,terminal=terminal,media=media,domain_direct=domain_direct,external_fixtures=fixture_archive is not None)
        web,mail=unused_port(),unused_port()
        while web==mail: mail=unused_port()
        if domain_link is not None:
            # Infrastructure-only boot exposes no private Caddy or mail forward.
            forwards=f'restrict=on,hostfwd=tcp:127.0.0.1:{web}-10.0.2.15:8443'
        else:
            forwards=f'restrict=on,hostfwd=tcp:127.0.0.1:{web}-10.0.2.15:443,hostfwd=tcp:127.0.0.1:{mail}-10.0.2.15:2993'
            if domain:
                public_edge=unused_port()
                while public_edge in (web,mail): public_edge=unused_port()
                forwards+=f',hostfwd=tcp:127.0.0.1:{public_edge}-10.0.2.15:8443'
        network=['-nic',f'user,model=virtio-net-pci,mac=52:54:00:70:00:01,{forwards}']
        cid = None
        if terminal:
            cid = 10000+secrets.randbelow(2**30)
            network=['-device','pcie-root-port,id=p0webport,chassis=1',
                     '-netdev',f'user,id=p0web,{forwards}',
                     '-device',f'virtio-net-pci,bus=p0webport,netdev=p0web,id={RESTRICTED},mac=52:54:00:70:00:01',
                     '-device',f'vhost-vsock-pci,guest-cid={cid}']
        host,guest = socket.socketpair()
        phases=set()
        with host, guest, Timeline(scratch,number,phases) as timeline:
            lan_args = []
            descriptors = (guest.fileno(),)
            if domain_link is not None:
                descriptors += (domain_link.fileno(),)
                lan_args = ['-device','virtio-serial-pci',
                            '-chardev',f'socket,id=leaf,fd={domain_link.fileno()}',
                            '-device','virtserialport,chardev=leaf,name=net.datamancy.leaf']
            credentials, imports = observer_credentials(suites, terminal, rtc)
            if rtc:
                verify_private_lan()
                lan_args = ['-netdev','tap,id=rtclan,ifname=rtcpeer,script=no,downscript=no',
                            '-device','virtio-net-pci,netdev=rtclan,mac=02:00:00:52:54:02']
                if terminal:
                    lan_args = ['-device','pcie-root-port,id=p0rtcport,chassis=2',*lan_args[:-1],
                                lan_args[-1]+f',bus=p0rtcport,id={RTC}']
            args=['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host',
                  '-smp','6',*ram_args,'-display','none','-monitor','none','-serial','stdio',
                  '-chardev',f'socket,id=wire,fd={guest.fileno()}','-serial','chardev:wire',
                  '-qmp',f'unix:{qmp},server=on,wait=off',*network,
                  '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd',
                  '-drive',f'if=pflash,format=raw,file={vf}',
                  '-drive',f'if=none,id=root,format=qcow2,readonly=on,file={image}',
                  '-device','virtio-blk-pci,drive=root,bootindex=1','-drive',f'if=virtio,format=raw,file={disk}',
                  '-smbios',(p/'policy').read_text().strip(),*lan_args,*leaf_args,*telemetry_args,*diagnostics('full-sso',p/'observer',86400,independent=True,observer_uart=True,public_credentials=credentials,import_credentials=imports)]
            if sum(len(v.encode())+1 for v in args if v.startswith('type=11,'))>65525:
                raise RuntimeError('combined observer inputs exceed SMBIOS capacity')
            if telemetry_host is not None:
                def abort_observer():
                    try:host.shutdown(socket.SHUT_RDWR)
                    except OSError:pass
                memory=Controller(elastic_base_gib,scratch/f'memory-site-{number}.jsonl',qmp,telemetry_host,abort_observer)
            # Recheck after disk/commissioning work. Only the legacy fixed
            # allocation uses the up-front host memory admission rule.
            admit(scratch,elastic=elastic_base_gib is not None)
            print(f'Site {number}: live boot timeline {timeline.path}',flush=True)
            proc=sp.Popen(args,pass_fds=(*descriptors,*leaf_fds,*telemetry_fds),stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL)
            guest.close()
            if domain_link is not None: domain_link.close()
            if leaf_guest is not None: leaf_guest.close()
            if telemetry_guest is not None: telemetry_guest.close()
            reader=threading.Thread(target=observe_boot,args=(proc.stdout,phases),daemon=True)
            complete=False
            try:
                reader.start(); timeline.event('vm-launched')
                if memory is not None:memory.start()
                session=Session(host,p,web,mail,timeline)
                try:
                    session.ready()
                    timeline.event('database-bindings-verified',profile='direct' if domain_direct else 'sso')
                    if memory is not None:memory.check()
                except Exception:
                    timeline.event('readiness-not-reached'); raise
                session.rtc = rtc
                session.disjoint = disjoint
                session.files = files
                session.social = social
                session.importer = importer
                session.operators = operators
                session.board = board
                session.desk = desk
                session.chore = chore
                session.home = home
                session.media = media
                session.terminal, session.qmp, session.cid, session.terminal_open = terminal, qmp, cid, False
                session.public_edge = public_edge
                with ExitStack() as routes:
                    if domain:
                        exchange(leaf_host,b'DOMAIN1')
                        chain,key,fingerprint=verified_leaf()
                        if fingerprint!=expected_fingerprint: raise RuntimeError('production leaf changed during site boot')
                        session.domain_crl=revocation
                        session.edge_link=leaf_host  # Dedicated status-only channel for edge lifecycle controls.
                        provision(leaf_host,chain,key)
                        del chain,key
                        verify_edge(public_edge,ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt'),fingerprint)
                        public = public_edge if gateway is None else routes.enter_context(gateway(public_edge,fingerprint))
                        from hairpin import Ingress
                        session.ordinary_hairpin=isinstance(public,Ingress)
                        if session.ordinary_hairpin:
                            from domain_crl import endpoint
                            from hairpin_lan import CRL_HOST
                            if endpoint(revocation)[0]!=CRL_HOST:raise RuntimeError('unreviewed CA endpoint')
                            transport=public.routes(web,fingerprint)
                        else:
                            transport=split(public,web)
                        session.domain_port,session.domain_snapshot,mux_stop=routes.enter_context(transport)
                        session.domain_stop = routes.close
                    yield session
                    if suites and session.line(time.monotonic()+30) != b'FULL-COMPLETE':
                        raise RuntimeError('guest did not finish the case sequence')
                    if memory is not None:memory.check()
                    complete=True
            finally:
                try:
                    if memory is not None:memory.stop()
                    if leaf_host is not None: leaf_host.close()
                    timeline.event('shutdown-requested')
                finally: failure=stop_vm(proc,qmp,timeout=260)
                reader.join(timeout=5)
                if not reader.is_alive(): proc.stdout.close()
                if failure is None and (domain or domain_link is not None):
                    try:
                        stopped_site(disk, timeline, audit=complete, direct=domain_direct)
                    except Exception:
                        failure = 'stopped P0SITE filesystem or application inventory rejected'
                timeline.event('shutdown-failed' if failure else 'shutdown-clean',console_phases=sorted(phases.copy()))
                if failure: raise RuntimeError('unclean full-site shutdown: '+failure)
                print(f'Site {number}: clean ACPI shutdown',flush=True)
                if complete and memory is not None:memory.check_finished()

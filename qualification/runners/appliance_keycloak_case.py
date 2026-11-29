"""Local owner side of the selected v2 Keycloak WEB case. Never imports a historical result.

Only the synchronous, pinned VM lifecycle calls the phase callbacks. No resume, caller-selected
site/route/actor, external credentials, arbitrary browser command or receipt-import mode.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import stat
import sys
from types import SimpleNamespace
from uuid import uuid4

HOST_CODE = {
    'test-private-browser-transport.py': '7e5c611d8d818495e7a4b491d848075cf7b4a7efc65661bf9dab681d5f76fec0',
    'tests/private-browser-transport.sh': '5da5552c7dba4512f48dfa2598a80bde940f7d70292a1501fb23a65ae58f48b6',
    'ovmf_test.py': '11c81d56d8f38354e298b70775a117ecbcf109ffd5075b01ba35a94e35bbeb20',
    'cold-site.py': '5365e94ee49325cafb53436f01421b5ce7ff4d351030ec62dc5991a0ab9626e6',
}
PW_TREE = 'ff93caa67c6bd5780704fcca3b8a9b5dc76433c02532dc3c15b894fcfd84b8e0'  # 1.58.2 + matching core
ORIGIN = 'https://auth.p0.home.arpa/'
PHASES = ('first-use', 'reboot', 'restore')


def need(ok):
    if not ok:
        raise ValueError('Appliance browser case refused')


def admission(ok, label):
    if not ok:
        # Only static stage labels; never interpolate paths or child diagnostics.
        print(f'Appliance browser admission refused: {label}.', file=sys.stderr)
        need(False)


def file_sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def hexpin(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def playwright_tree(module):
    need(module.name == 'playwright' and module.parent.name == 'node_modules' and module.resolve() == module)
    rows = []
    for root in (module, module.parent / 'playwright-core'):
        need(root.resolve() == root and root.is_dir() and (root / 'package.json').is_file())
        for path in root.rglob('*'):
            need(not path.is_symlink())
            if not path.is_dir():
                need(path.is_file() and path.stat().st_size <= 16*1024*1024 and len(rows) < 1024)
                rows.append(f'{path.relative_to(module.parent)}\t{file_sha(path)}\n')
    return hashlib.sha256(''.join(sorted(rows)).encode()).hexdigest()


def sync_parent(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Case:
    def __init__(self, root, binding, row, verify, save, cold):
        self.root, self.binding, self.verify, self.save, self.cold = root, binding, verify, save, cold
        self.image_sha = binding['imageSha256']
        self.required = (row['assertions'], row['restoreAssertions'])
        self.index, self.pending, self.original, self.fenced = 0, None, None, False
        self.records, self.witnesses = {}, set()
        self.id = str(uuid4())

    def publish(self, name, payload):
        self.records[name] = self.save(self.root / name, payload)
        return self.records[name]

    def unchanged(self):
        self.verify()
        for name, pin in self.records.items():
            path = self.root / name
            st = path.lstat()
            need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.getuid() and
                 st.st_nlink == 1 and st.st_size <= 16384 and file_sha(path) == pin)

    def claim(self):
        self.root.mkdir(mode=0o700, exist_ok=False)
        self.root.chmod(0o700)
        sync_parent(self.root.parent)
        self.publish('case-intent.json', {'schemaVersion': 1, 'invocationId': self.id, **self.binding,
                                          'origin': ORIGIN, 'mode': 'scoped-appliance-browser'})

    def begin(self, phase):
        self.unchanged()
        need(self.index < 3 and phase == PHASES[self.index] and self.pending is None and
             'case-intent.json' in self.records)
        if self.index:
            site = self.root / 'vm/site-custody.json'
            need(site.resolve() == site and file_sha(site) == self.original)
        self.pending = self.publish(phase + '-intent.json', {'invocationId': self.id, 'phase': phase,
            'caseIntentSha256': self.records['case-intent.json'],
            **({'installResultSha256': self.records['install-result.json']} if self.index else {})})

    @contextmanager
    def source_fence(self, source):
        need(self.index == 2 and self.pending and not self.fenced and source == self.root / 'vm/site.raw')
        with self.cold['opened'](source, os.O_RDWR | os.O_NONBLOCK) as fd:
            self.cold['check_file'](fd)
            with self.cold['cold_lease'](fd):
                self.cold['check_site'](fd)
                yield
                need(fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK)
        self.fenced = True  # run_phase has stopped the restored VM, observed unmount/poweroff and fsck'd it.

    def completed(self, phase, identity, witness, cold_source):
        self.unchanged()
        need(self.index < 3 and phase == PHASES[self.index] and self.pending and hexpin(identity) and hexpin(witness)
             and witness not in self.witnesses)
        if self.index:
            need(identity == self.original)
        else:
            self.original = identity
        need((phase == 'restore' and self.fenced and hexpin(cold_source)) or
             (phase != 'restore' and not self.fenced and cold_source is None))
        payload = {'schemaVersion': 1, 'case': self.binding['case'], 'invocationId': self.id,
                   'phaseIntentSha256': self.pending, 'siteOracleSha256': identity, 'strictUiWitnessSha256': witness}
        if phase != 'reboot':
            restored = phase == 'restore'
            self.publish(('restore' if restored else 'install') + '-result.json', dict(payload,
                phase='RESTORE' if restored else 'INSTALL', assertions=dict.fromkeys(self.required[restored], True),
                **({'sourceInstallSha256': self.records['install-result.json'], 'stoppedSourceSha256': cold_source}
                   if restored else {})))
        else:
            self.publish('reboot-check.json', dict(payload, phase='reboot'))
        self.witnesses.add(witness)
        self.index += 1
        self.pending = None


def failure_kind(root, phase, read_private):
    # The fixture is protected. Do not copy a stage string, HTTP body, URL or exception into case evidence.
    try:
        raw = read_private(root / 'vm/keycloak' / (phase + '.failure-stage'))
    except (OSError, RuntimeError, ValueError):
        return 'lifecycle-incomplete'
    return {b'native account profile API unauthorized\n': 'profile-401',
            b'native account profile API forbidden\n': 'profile-403',
            b'native account UI original controls not rendered\n': 'profile-not-rendered',
            b'native anonymous account UI identity disclosure\n': 'anonymous-disclosure'}.get(raw, 'browser-incomplete')


def execute(binding, row, paths, verify_case, save, check_only):
    image, root, browser, module, notice = paths
    need(os.getuid() != 0 and all(p.is_absolute() and p.resolve() == p for p in paths) and
         root.parent.is_dir() and root.parent.stat().st_uid == os.getuid() and
         stat.S_IMODE(root.parent.stat().st_mode) == 0o700 and not os.path.lexists(root) and
         not any(path.is_relative_to(hidden) for path in (root, browser, module)
                 for hidden in (Path('/tmp'), Path('/run'))) and
         len(os.fsencode(root / 'vm/first-use/browser.sock')) < 108 and
         hexpin(binding['imageSha256']) and hexpin(binding['chromiumSha256']) and
         image.is_file() and browser.is_file() and os.access(browser, os.X_OK))
    image_dir = Path(__file__).resolve().parents[2] / 'image'

    def verify():
        verify_case()
        need(all((image_dir / n).resolve() == image_dir / n and file_sha(image_dir / n) == pin
                 for n, pin in HOST_CODE.items()))
        admission(playwright_tree(module) == PW_TREE, 'Playwright distribution')
        admission(file_sha(browser) == binding['chromiumSha256'], 'Chromium digest')

    # Source + logical age archive + separately allocated restore all live on this filesystem.
    # Refuse a known-impossible recovery before spending first use; this is not a space reservation.
    site_gib = 52
    admission(shutil.disk_usage(root.parent).free >= (3 * site_gib + 1) * 1024**3, 'cold recovery capacity')
    verify()
    admission(file_sha(image) == binding['imageSha256'], 'release image digest')
    # Trusted local transport, not code supplied by a case context. Its other imports are stdlib + pinned ovmf_test.
    sys.path.insert(0, str(image_dir))
    try:
        tr = runpy.run_path(str(image_dir / 'test-private-browser-transport.py'))
        cold = runpy.run_path(str(image_dir / 'cold-site.py'))
    finally:
        sys.path.pop(0)
    args = SimpleNamespace(image=image, run=root / 'vm', browser=browser, lifecycle=True, account_ui_readback=True,
                           searxng=False, planka_notice=notice, new_recovery_dir=None,
                           accept_disposable_qbt_notice=not check_only, playwright_module=module,
                           chromium_sha256=binding['chromiumSha256'], cpus=8, memory_mib=32768, site_gib=site_gib,
                           boot_seconds=3000, init_grace_seconds=1200, runner_seconds=300, cold_seconds=7200,
                           shutdown_seconds=900, no_issuer_trace=False, settle_within_boot=True)
    policy_pin = hashlib.sha256(tr['policy'](notice)).hexdigest()
    need(tr['HOST'] == 'auth.p0.home.arpa' and tr['USER'] == 'labowner' and
         tr['runner_command'](args, browser, 'first-use')[-1] == '--account-ui-readback')
    if check_only:
        tr['standalone_image'](image)
        verify()  # Admission must still describe the exact installed bytes after reading the image.
        print('ADMITTED: Keycloak appliance browser case; no VM, credentials, or phase result.')
        return
    case = Case(root, dict(binding, policySha256=policy_pin, playwrightTreeSha256=PW_TREE), row, verify, save, cold)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    case.claim()
    try:
        tr['launch'](args, (), case=case)
    except (Exception, KeyboardInterrupt) as error:
        phase = PHASES[min(case.index, 2)]
        if isinstance(error, tr['ShutdownTimeout']):
            reason = 'acpi-shutdown-timeout'
        elif isinstance(error, tr['InitializerSettlementTimeout']):
            reason = 'initializer-settlement-timeout'
        else:
            reason = failure_kind(root, phase, tr['private_read'])
        case.publish('stopped.json', {'invocationId': case.id, 'phase': phase, 'reason': reason})
        print(f'Scoped appliance browser stopped: {phase}, {reason}; do not replay.', file=sys.stderr)
        raise
    need(case.index == 3 and case.pending is None)
    case.unchanged()
    print('PASS: scoped Keycloak appliance browser INSTALL and independent RESTORE; not whole-trial qualification.')

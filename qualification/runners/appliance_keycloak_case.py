"""Local owner side of scoped v2 appliance browser cases with the Keycloak predecessor. Never imports a historical result.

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
    'tests/guest-seafile-observe.sh': '02a7a41b3aca1624a6ffd2492370912b2abba5d121bc0e36fd670681aac27502',
    'tests/private-browser-seafile/worker.py': 'f65defdde4ef0b4495c1643d0b89f5a6625ac594b7728d428535d1222c7e0f75',
    'test-private-browser-transport.py': '6959bb23b0874c6a4a9e7ff90dceeb3b9ea757327fbfc808c1c9465c8b8200f6',
    'tests/private-browser-transport.sh': '65b7589ea4cd68efa62977748cda917be6257c8e7e84d2acea644476c4dae20a',
    'ovmf_test.py': '7acce44bb4f22e65aa185441afa0f4b19fb4c7cc2f1fe0c2821216471d8c5d43',
    'cold-site.py': '595e126d5cc0b60075c0259aeffaf3ab00a8154ad4cb4b28d7bf6876970eb559',
}
PW_TREE = 'ff93caa67c6bd5780704fcca3b8a9b5dc76433c02532dc3c15b894fcfd84b8e0'  # 1.58.2 + matching core
KEYCLOAK = 'keycloak--workflow--web--browser'
SEARXNG = 'searxng--workflow--web--browser'
WIKI = 'wikijs--workflow--web--browser'
WIKI_FULL_IMAGE = 'fa5b4614b8739382f5cb32f5202140d5403d32c9b91043afab1fff8e1e0a3e8f'
WIKI_SCOPED_IMAGE = '0265cc3e8d51945efe6b1befdf06edc76d8fbad27f87572724e5e935547de8f1'
SEAFILE = 'seafile--workflow--web--browser'
SEAFILE_V4_IMAGE = '2da2bb45d359b1d21cb6e746ea0b06ffb17140a287b65bf5750da14fd438210c'
ALERTS = 'alertmanager--workflow--web--browser'
ALERTMANAGER_IMAGE = 'd96ac2a03fad18c6f6634e105dbd0a8f81181decebb793cacf02b0e4e0247040'
NTFY = 'ntfy--workflow--web--browser'
FORGEJO = 'forgejo--workflow--web--browser'
FORGEJO_IMAGE = 'e1f3d65cf08bbdac4be816e276db5b77fd11958de8104e7e2e50f2c80a2f1df4'
SOGO = 'sogo--workflow--web--browser'
SOGO_REVIEW_IMAGE = 'e0a3b9a7ea5b7afd1a6fd8fd062b92209c1c4ef095ac5051a07fa08a82be616a'  # offline only
PROMETHEUS = 'prometheus--workflow--web--browser'
PROMETHEUS_REVIEW_IMAGE = 'b5da127dd6ae5e3345b0dc889f1292a1129d7ecb2c76cc5291f29f857f811f7e'  # offline only
GRAFANA = 'grafana--workflow--web--browser'
QBT = 'qbittorrent--workflow--web--browser'
QBT_REVIEW_IMAGE = '58d004ecbf353daba7fc50a3dd86af2d808f5ea0c3baa87e82d0c9c1201c90cf'  # offline only
ERP = 'erpnext--workflow--web--browser'
ERP_REVIEW_IMAGE = '27dac49a8c062f54d26c1a52a3f8ba77dfcda8b761cd227e182b6bddd252fed8'  # offline only
MAS = 'matrix-authentication-service--workflow--web--browser'
ELEMENT = 'element--workflow--web--browser'
ELEMENT_REVIEW_IMAGE = '4d65878275d862a7f54e0119257baf13bd174fa28a6816949345b2cd9a11961f'  # offline only
MAS_REVIEW_IMAGE = '31b045fcc1ca4039cd1ca9046c8bb02ac2913d7b20f2db95c0350820e0bd4ad7'  # offline only
QBT_ACTOR_SHA = '20835271402963e5fc919f06af938f5a817121df4e0a5db6dbe24d3e405cfb6d'
# Offline review candidate only. This pin confers no live admission.
GRAFANA_REVIEW_IMAGE = '2e58a313cc8e646dbec85684ab9227e83a4043705f15cc3c071cbc69a80f4ca2'
# No admitted image/compiled route pair. No environment or command line override.
NTFY_REVIEWED_ROUTES = {}
ORIGINS = {ELEMENT: 'https://chat.p0.home.arpa/', MAS: 'https://matrix-auth.p0.home.arpa/', ERP: 'https://erp.p0.home.arpa/', QBT: 'https://qbittorrent.p0.home.arpa/', GRAFANA: 'https://grafana.p0.home.arpa/', PROMETHEUS: 'https://prometheus.p0.home.arpa/', SOGO: 'https://groupware.p0.home.arpa/', FORGEJO: 'https://forgejo.p0.home.arpa/', SEAFILE:'https://files.p0.home.arpa/', ALERTS: 'https://alerts.p0.home.arpa/', NTFY:'https://ntfy.p0.home.arpa/',WIKI: 'https://wiki.p0.home.arpa/', KEYCLOAK: 'https://auth.p0.home.arpa/', SEARXNG: 'https://websearch.p0.home.arpa/'}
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
        need(binding['case'] in ORIGINS)
        self.search_oracle = self.delivery = None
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
                                          'origin': ORIGINS[self.binding['case']], 'mode': 'scoped-appliance-browser'})

    def begin(self, phase):
        self.unchanged()
        if self.binding.get('recoveryKeyProvisioning') == 'first-start-v1':
            need('recovery-binding.json' in self.records)
        need(self.index < 3 and phase == PHASES[self.index] and self.pending is None and
             'case-intent.json' in self.records)
        if self.index:
            site = self.root / 'vm/site-custody.json'
            need(site.resolve() == site and file_sha(site) == self.original)
        self.pending = self.publish(phase + '-intent.json', {'invocationId': self.id, 'phase': phase,
            'caseIntentSha256': self.records['case-intent.json'],
            **({'recoveryBindingSha256': self.records['recovery-binding.json']} if 'recovery-binding.json' in self.records else {}),
            **({'installResultSha256': self.records['install-result.json']} if self.index else {})})

    @contextmanager
    def source_fence(self, source, *, expected_cut=None):
        need(self.index == 2 and self.pending and not self.fenced and source == self.root / 'vm/site.raw')
        need((self.binding['case'] == QBT) == (expected_cut is not None))
        def fingerprint(st):
            return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
        def verify_cut(fd):
            if expected_cut is not None:
                identity, pin = expected_cut
                need(fingerprint(os.fstat(fd)) == fingerprint(source.lstat()) == identity and hexpin(pin))
        with self.cold['opened'](source, os.O_RDWR | os.O_NONBLOCK) as fd:
            self.cold['check_file'](fd)
            with self.cold['cold_lease'](fd):
                self.cold['check_site'](fd)
                verify_cut(fd)
                if expected_cut is not None:
                    with os.fdopen(os.dup(fd), 'rb') as stream:
                        need(hashlib.file_digest(stream, 'sha256').hexdigest() == expected_cut[1])
                    verify_cut(fd)
                yield
                verify_cut(fd)
                need(fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK)
        self.fenced = True  # run_phase has stopped the restored VM, observed unmount/poweroff and fsck'd it.

    def completed(self, phase, identity, witness, cold_source, *, search=None, delivery=None, wiki=None, ntfy=None, silence=None, seafile=None, forgejo=None, sogo=None, prometheus=None, grafana=None):
        self.unchanged()
        need(self.index < 3 and phase == PHASES[self.index] and self.pending and hexpin(identity) and hexpin(witness)
             and witness not in self.witnesses)
        extra = {}
        if self.binding['case'] == SEARXNG:
            need(isinstance(search, tuple) and len(search) == 2 and all(hexpin(v) for v in search))
            ui, oracle = search
            need(ui != witness and ui not in self.witnesses and (not self.index or oracle == self.search_oracle))
            extra = {'searchUiWitnessSha256': ui, 'originalSearchOracleSha256': oracle}
        else:
            need(search is None)
        if self.binding['case']==NTFY:
            need(hexpin(ntfy) and (not self.index or self.ntfy_oracle==ntfy));self.ntfy_oracle=ntfy;extra['originalNtfyOracleSha256']=ntfy
        else:need(ntfy is None)
        if self.binding['case']==WIKI:
            need(hexpin(wiki) and (not self.index or self.wiki_oracle==wiki)); self.wiki_oracle=wiki
            extra['originalHandbookOracleSha256']=wiki
        else: need(wiki is None)
        if self.binding['case']==ALERTS:
            need(hexpin(silence) and (not self.index or self.silence_oracle==silence)); self.silence_oracle=silence
            extra['originalSilenceOracleSha256']=silence
        else: need(silence is None)
        if self.binding['case']==PROMETHEUS:
            need(hexpin(prometheus) and prometheus==self.records.get('prometheus-original-window.json') and
                 witness==self.records.get('prometheus-'+phase+'.checked.json') and
                 (not self.index or self.prometheus_window==prometheus))
            self.prometheus_window = prometheus
            extra['originalPrometheusWindowSha256'] = prometheus
        else:
            need(prometheus is None)
        if self.binding['case']==GRAFANA:
            need(hexpin(grafana) and (not self.index or self.grafana_oracle==grafana))
            self.grafana_oracle=grafana
            extra['originalGrafanaLocalHistorySha256']=grafana
        else:
            need(grafana is None)
        if self.binding['case']==SOGO:
            need(hexpin(sogo) and (not self.index or self.sogo_oracle == sogo))
            self.sogo_oracle = sogo
            extra['originalGroupwareSha256'] = sogo
        else:
            need(sogo is None)
        if self.binding['case']==FORGEJO:
            need(hexpin(forgejo) and (not self.index or self.forgejo_oracle == forgejo))
            self.forgejo_oracle = forgejo
            extra['originalPrivateIssueSha256'] = forgejo
        else:
            need(forgejo is None)
        if self.binding['case']==SEAFILE:
            need(hexpin(seafile) and (not self.index or self.seafile_oracle==seafile)); self.seafile_oracle=seafile
            extra['originalSeafileOracleSha256']=seafile
        else: need(seafile is None)
        if self.binding['case'] == QBT:
            fence = self.records.get('qbt-fence.json')
            need(hexpin(fence) and witness == self.records.get(f'vm/{phase}/qbt-ui.json') and
                 hexpin(self.records.get(f'vm/{phase}/qbt-local-attempt.json')))
            extra['originalTransferFenceSha256'] = fence
            if phase != 'first-use':
                read = self.records.get(f'qbt-{phase}-read.json')
                cut = self.records.get('qbt-source-cut.json')
                need(hexpin(read) and hexpin(cut))
                extra.update(targetReadSha256=read, stoppedSourceCutSha256=cut)
            if phase == 'restore':
                snapshot = self.records.get('qbt-snapshot-intent.json')
                need(hexpin(snapshot))
                extra['snapshotIntentSha256'] = snapshot
        if self.binding.get('privateOwnerDelivery'):
            need(self.binding['case'] in (SEARXNG, PROMETHEUS, QBT) and hexpin(delivery) and (not self.index or self.delivery == delivery))
            self.delivery = delivery
            extra['originalPrivateDeliverySha256'] = delivery
        else:
            need(delivery is None)
        if self.index:
            need(identity == self.original)
        else:
            self.original = identity
        need((phase == 'restore' and self.fenced and hexpin(cold_source)) or
             (phase != 'restore' and not self.fenced and cold_source is None))
        payload = {'schemaVersion': 1, 'case': self.binding['case'], 'invocationId': self.id,
                   'phaseIntentSha256': self.pending, 'siteOracleSha256': identity, 'strictUiWitnessSha256': witness, **extra}
        if phase != 'reboot':
            restored = phase == 'restore'
            self.publish(('restore' if restored else 'install') + '-result.json', dict(payload,
                phase='RESTORE' if restored else 'INSTALL', assertions=dict.fromkeys(self.required[restored], True),
                **({'sourceInstallSha256': self.records['install-result.json'], 'stoppedSourceSha256': cold_source}
                   if restored else {})))
        else:
            self.publish('reboot-check.json', dict(payload, phase='reboot'))
        if search is not None:
            self.search_oracle = oracle
            self.witnesses.add(ui)
        self.witnesses.add(witness)
        self.index += 1
        self.pending = None


def failure_kind(root, phase, read_private, *, search=False, seafile=False, ntfy=False):
    # The fixture is protected. Do not copy a stage string, HTTP body, URL or exception into case evidence.
    if ntfy:
        name = 'install' if phase == 'first-use' else phase
        try:
            raw = read_private(root / 'vm/ntfy' / (name + '.failure-stage'))
        except (OSError, RuntimeError, ValueError):
            return 'lifecycle-incomplete'
        stages = ('ntfy-identity','ntfy-inputs','ntfy-original-publish','ntfy-original-oracle','ntfy-nonsubscriber-recheck',
                  'ntfy-anonymous-history-denial','ntfy-anonymous-context',*(f'ntfy-{role}-{step}'
                  for role in ('subscriber','nonsubscriber') for step in ('context','s256-group','reader','native-self','poll')))
        return {f'{s}\n'.encode('ascii'):s for s in stages}.get(raw,'ntfy-incomplete')
    if seafile:
        name = 'install' if phase == 'first-use' else phase
        try:
            raw = read_private(root / 'vm/seafile' / (name + '.failure-stage'))
        except (OSError, RuntimeError, ValueError):
            return 'lifecycle-incomplete'
        stages = ('mail-receive','mail-session-absent','mail-session-unbound','mail-link','mail-not-requested','mail-no-response','mail-issuer-response',
                  'mail-confirmation-required','mail-continuation','mail-callback','mail-return','mail-chain','gateway','account')
        labels = {f'seafile-identity-{s}\n'.encode('ascii'):f'seafile-{s}' for s in stages}
        for name in ('file-exchange','file-ack','file-oracle','file-driver-exit',
                     *('mail-settlement-'+step for step in ('trust','connect','peer','login','status','count','uids','close'))):
            labels[f'seafile-{name}\n'.encode('ascii')] = 'seafile-'+name
        return labels.get(raw,'seafile-incomplete')
    if search:
        name = 'install' if phase == 'first-use' else phase
        try:
            raw = read_private(root / 'vm/searxng' / (name + '.failure-stage'))
        except (OSError, RuntimeError, ValueError):
            pass  # The identity predecessor or a lifecycle operation may have stopped first.
        else:
            return {b'edge-callback-http-500\n': 'edge-callback-http-500', b'edge-login\n': 'edge-login',
                    b'edge-otp\n': 'edge-otp', b'edge-callback\n': 'edge-callback',
                    b'issuer-sso\n': 'issuer-sso', b'edge-callback-refused\n': 'edge-callback-refused',
                    b'edge-return-forbidden\n': 'edge-return-forbidden', b'edge-return-unavailable\n':'edge-return-unavailable',
                    b'edge-otp-no-redirect\n':'edge-otp-no-redirect'}.get(raw, 'search-incomplete')
    try:
        raw = read_private(root / 'vm/keycloak' / (phase + '.failure-stage'))
    except (OSError, RuntimeError, ValueError):
        return 'lifecycle-incomplete'
    return {b'private owner mailbox admission\n': 'owner-mail-admission',
            b'private owner verification prompt\n': 'owner-mail-prompt',
            b'private owner verification message\n': 'owner-mail-message',
            b'private owner verification return\n': 'owner-mail-return',
            b'native account profile API unauthorized\n': 'profile-401',
            b'native account profile API forbidden\n': 'profile-403',
            b'native account UI original controls not rendered\n': 'profile-not-rendered',
            b'native anonymous account UI identity disclosure\n': 'anonymous-disclosure'}.get(raw, 'browser-incomplete')


def scoped_review_policy(path, case, grafana_actors=None):
    """Validate the original scoped commissioning record without generating or rewriting it."""
    profiles = {
        FORGEJO: ('FORGEJO1', 'forgejo-roster=owner-collaborator-nonmember'),
        SOGO: ('SOGO1', 'sogo=private-drafts'),
        PROMETHEUS: ('PROMETHEUS-V1', 'owner-mail=private-delivery'),
        QBT: ('QBITTORRENT1', 'owner-mail=private-delivery\nqbt-fixture=temporary-private-original-v1'),
        ERP: ('ERP1', 'owner-mail=private-delivery'),
        MAS: ('MAS1', 'owner-mail=private-delivery\nmas-member-a=chatfirst\nmas-member-b=chatsecond\nmas-nonmember=chatoutside'),
        ELEMENT: ('ELEMENT1', 'owner-mail=private-delivery\nelement-member-a=chalkcreator\nelement-member-b=chalkmember\nelement-nonmember=chalkvisitor'),
    }
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 49152)
        raw = stream.read(49153)
        need(len(raw) == st.st_size)
    if case == GRAFANA:
        need(callable(grafana_actors))
        grafana_actors(raw)
        return hashlib.sha256(raw).hexdigest()
    version, profile = profiles[case]
    head = (f'P0-COMMISSION-{version}\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
            f'qbittorrent=not-accepted\n{profile}\n')
    text = raw.decode('utf-8')
    terms = text.removeprefix(head)
    if case == ERP:
        visitor = re.match(r'erp-restricted=([a-z][a-z0-9]{2,23})\n', terms)
        need(len(raw) <= 2048 and visitor and visitor[1] not in {
            'labowner','admin','administrator','root','guest','system','default','support','rssobserver',
            'true','false','null','yes','off','p0verify'})
        terms = terms[visitor.end():]
    need(text.startswith(head) and terms.strip() and terms.endswith('\n') and
         not re.search(r'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms) and
         all(c == '\n' or c.isprintable() and c not in '<>' for c in text))
    return hashlib.sha256(raw).hexdigest()


def execute(binding, row, paths, verify_case, save, check_only, *, grafana_actors=None, alerts_host=None):
    image, root, browser, module, notice = paths
    need(binding['case'] in ORIGINS and binding['case'] == row['serviceId'] + '--workflow--web--browser')
    forgejo = binding['case'] == FORGEJO
    scoped_review = {SOGO: 'SOGo', PROMETHEUS: 'Prometheus', GRAFANA: 'Grafana', QBT: 'qBittorrent', ERP: 'ERPNext', MAS: 'MAS', ELEMENT: 'Element'}.get(binding['case'])
    if scoped_review:
        admission(check_only, scoped_review + ' live admission held pending exact-image and phase review')
    if binding['case'] == ERP:
        admission(binding['imageSha256'] == ERP_REVIEW_IMAGE, 'ERP1 offline review image')
    if binding['case'] == QBT:
        admission(binding['imageSha256'] == QBT_REVIEW_IMAGE, 'QBITTORRENT1 offline review image')
    if forgejo:
        admission(binding['imageSha256'] == FORGEJO_IMAGE and image.stat().st_mode & 0o222 == 0, 'exact read-only FORGEJO1 image')
    if binding['case'] == SOGO:
        admission(binding['imageSha256'] == SOGO_REVIEW_IMAGE, 'SOGO1 offline review image')
    if binding['case'] == PROMETHEUS:
        admission(binding['imageSha256'] == PROMETHEUS_REVIEW_IMAGE, 'Prometheus history offline review image')
    if binding['case'] == GRAFANA:
        admission(binding['imageSha256'] == GRAFANA_REVIEW_IMAGE, 'Grafana roster review image')
    if binding['case'] == MAS:
        admission(binding['imageSha256'] == MAS_REVIEW_IMAGE, 'MAS1 offline review image')
    if binding['case'] == ELEMENT:
        admission(binding['imageSha256'] == ELEMENT_REVIEW_IMAGE, 'ELEMENT1 offline review image')
    search = binding['case'] == SEARXNG
    seafile = binding['case'] == SEAFILE
    if seafile:
        # Only the reviewed ten-fragment files image. The common checks below also hash
        # the actual image and read the V4 roster and notice-free policy from its live root.
        admission(binding['imageSha256'] == SEAFILE_V4_IMAGE and image.stat().st_mode & 0o222 == 0,
                  'exact read-only Seafile V4 image required')
    owner_only = notice == Path('-')
    need((not owner_only or binding['case'] in (KEYCLOAK, SEARXNG, SEAFILE, WIKI)) and (not seafile or owner_only))
    if owner_only:
        notice, paths = None, paths[:-1]
    wiki = binding['case'] == WIKI
    ntfy=binding['case']==NTFY
    route_pin=None
    if ntfy:
        route_pin = NTFY_REVIEWED_ROUTES.get(binding['imageSha256'])
        admission(hexpin(route_pin) and image.stat().st_mode & 0o222 == 0, 'independent NTFY1 image and route admission required')
    alerts = binding['case'] == ALERTS
    if alerts:
        admission(binding['imageSha256'] == ALERTMANAGER_IMAGE and image.stat().st_mode & 0o222 == 0,
                  'exact read-only ALERTMANAGER1 image')
    if wiki:
        admission(binding['imageSha256']==(WIKI_SCOPED_IMAGE if owner_only else WIKI_FULL_IMAGE) and
                  image.stat().st_mode & 0o222 == 0, 'exact read-only handbook image for this notice mode')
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
        if binding['case'] == QBT:
            actor = image_dir / 'tests/qbittorrent-actor.py'
            need(actor.resolve() == actor and file_sha(actor) == QBT_ACTOR_SHA)
        need(all((image_dir / n).resolve() == image_dir / n and file_sha(image_dir / n) == pin
                 for n, pin in HOST_CODE.items()))
        admission(playwright_tree(module) == PW_TREE, 'Playwright distribution')
        admission(file_sha(browser) == binding['chromiumSha256'], 'Chromium digest')

    verify()
    # Trusted local transport, not code supplied by a case context. Its other imports are stdlib + pinned ovmf_test.
    sys.path.insert(0, str(image_dir))
    try:
        tr = runpy.run_path(str(image_dir / 'test-private-browser-transport.py'))
        cold = runpy.run_path(str(image_dir / 'cold-site.py'))
    finally:
        sys.path.pop(0)
    site_gib = tr['scoped_site_gib'](binding['case'], binding['imageSha256'])
    # Read-only review does not allocate the three lifecycle disks. Check capacity only for execution.
    if not check_only:
        admission(shutil.disk_usage(root.parent).free >= (3 * site_gib + 1) * 1024**3, 'cold recovery capacity')
    admission(file_sha(image) == binding['imageSha256'], 'release image digest')

    def readback(helper, *args, **kwargs):
        try:
            return tr[helper](*args, **kwargs)
        except tr['MissingMediaTool'] as error:
            admission(False, str(error))

    if scoped_review:
        # No worker import, custody, allocation, or phase invocation in this source check.
        policy_pin = scoped_review_policy(notice, binding['case'], grafana_actors)
        if binding['case'] == QBT:
            readback('qbittorrent_review_site_policy', image, root.parent)
        elif binding['case'] == ERP:
            readback('erpnext_review_site_policy', image, root.parent)
        elif binding['case'] == MAS:
            readback('mas_review_site_policy', image, root.parent)
        elif binding['case'] == ELEMENT:
            readback('element_review_site_policy', image, root.parent)
        else:
            readback('owner_only_site_policy', image, root.parent)
        verify()
        admission(file_sha(image) == binding['imageSha256'] and scoped_review_policy(notice, binding['case'], grafana_actors) == policy_pin,
                  scoped_review + ' review inputs changed')
        print(f'Source closure checked; {scoped_review} live admission held.')
        return
    if forgejo:
        original_policy_pin = scoped_review_policy(notice, FORGEJO)
        media_policy = readback('scoped_forgejo_site_policy', image, root.parent)
        admission(file_sha(image) == binding['imageSha256'], 'FORGEJO1 image changed during readback')
        binding = dict(binding, forgejoNoticeFreePolicySha256=media_policy)
    if owner_only:
        # Bind the absence of product notices to the exact live root, not to a
        # caller-supplied sidecar or the release selection's name.
        policy_manifest_pin = (readback('scoped_wiki_site_policy',image,root.parent) if wiki else
                               readback('owner_only_site_policy',image,root.parent,seafile=seafile))
        admission(file_sha(image) == binding['imageSha256'], 'release image digest after policy readback')
        binding = dict(binding, **{('wikiNoticeFreePolicySha256' if wiki else 'ownerOnlySitePolicySha256'):policy_manifest_pin})
    if alerts:
        # Both CHECK and EXECUTE consume an original, private, notice-free record.
        original_policy_pin = hashlib.sha256(tr['policy'](notice, alerts=True)).hexdigest()
        media_policy = readback('scoped_alertmanager_site_policy', image, root.parent)
        admission(file_sha(image) == binding['imageSha256'], 'ALERTMANAGER1 image changed during readback')
        binding = dict(binding, alertsNoticeFreePolicySha256=media_policy)
    consent = not (alerts or ntfy or check_only or owner_only or forgejo)
    small = owner_only or forgejo
    args = SimpleNamespace(image=image, run=root / 'vm', browser=browser, lifecycle=True, forgejo=forgejo, account_ui_readback=not (wiki or ntfy or alerts or seafile or forgejo), alertmanager=alerts, wikijs=wiki, ntfy=ntfy, route_pin=route_pin, seafile=seafile,
                           searxng=search, private_owner_mail=search, planka_notice=notice, new_recovery_dir=None,
                           accept_disposable_qbt_notice=consent, playwright_module=module,
                           chromium_sha256=binding['chromiumSha256'], cpus=8, memory_mib=32768, site_gib=site_gib,
                           boot_seconds=900 if seafile else 480 if small else 3000, init_grace_seconds=90 if small else 1200,
                           runner_seconds=1800 if seafile else 900 if wiki or ntfy or alerts or forgejo else 300, cold_seconds=1800 if small else 7200,
                           shutdown_seconds=120 if small else 900, no_issuer_trace=False, settle_within_boot=True)
    commission = tr['policy'](notice, search, wiki, ntfy, alerts=alerts, consent=consent, seafile=seafile, forgejo=forgejo)
    policy_pin = hashlib.sha256(commission).hexdigest()
    if forgejo:
        need(policy_pin == original_policy_pin)
        args.forgejo_policy_sha256 = policy_pin
        need(tr['runner_command'](args, browser, 'first-use')[3:7] == ['--v2-guest', 'install', str(args.run/'forgejo'), policy_pin])
    if seafile: args.seafile_policy_sha256, args.seafile_image_sha256 = policy_pin, binding['imageSha256']
    if ntfy:
        args.ntfy_policy_sha256 = policy_pin
        readback('require_ntfy_notice_decision', image, root.parent, commission, binding['imageSha256'])
    if alerts:
        need(not consent and policy_pin == original_policy_pin)
        args.alerts_policy_sha256 = policy_pin
    need(tr['HOST'] == 'auth.p0.home.arpa' and tr['USER'] == 'labowner' and
         (forgejo or alerts or ntfy or wiki or seafile or tr['runner_command'](args, browser, 'first-use')[-1] == '--account-ui-readback'))
    if search:
        tr['admit_search_code']()
        need(tr['SEARCH_HOSTS'] == ('auth.p0.home.arpa', 'keycloak-auth.p0.home.arpa', 'websearch.p0.home.arpa'))
    if wiki:
        cmd=tr['runner_command'](args,browser,'first-use'); need(cmd[3]=='install' and cmd[5]==policy_pin)
    if alerts:
        for phase, name in zip(PHASES, ('install', 'reboot', 'restore')):
            need(tr['runner_command'](args, browser, phase) == ['/usr/bin/python3', '-IB',
                 str(alerts_host), name, str(args.run/'alertmanager'),
                 policy_pin, str(module), str(browser), args.chromium_sha256])
    if seafile:
        cmd=tr['runner_command'](args,browser,'first-use'); need(cmd[3]=='install' and cmd[5]==policy_pin)
    label = 'Forgejo' if forgejo else 'Seafile V4' if seafile else 'ntfy manual reader' if ntfy else 'Wiki.js' if wiki else ('SearXNG' if search else 'Keycloak')
    if check_only:
        readback('standalone_image', image)
        verify()  # Admission must still describe the exact installed bytes after reading the image.
        if alerts:
            print('Alertmanager image, original policy and phase commands checked; no site or VM.'); return
        print(f'ADMITTED: {label} appliance browser case; no VM, credentials, or phase result.')
        return
    args.recovery_store = tr['recovery_store'](os.environ.get('P0_SITE_RECOVERY_STORE'), root)
    case = Case(root, dict(binding, policySha256=policy_pin, playwrightTreeSha256=PW_TREE, siteGiB=site_gib, recoveryKeyProvisioning='first-start-v1', **({'privateOwnerDelivery': True} if search else {})), row, verify, save, cold)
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
            reason = failure_kind(root, phase, tr['private_read'], search=search, seafile=seafile, ntfy=ntfy)
        case.publish('stopped.json', {'invocationId': case.id, 'phase': phase, 'reason': reason})
        print(f'Scoped appliance browser stopped: {phase}, {reason}; do not replay.', file=sys.stderr)
        raise
    need(case.index == 3 and case.pending is None)
    case.unchanged()
    print(f'PASS: scoped {label} appliance browser INSTALL and independent RESTORE; not whole-trial qualification.')

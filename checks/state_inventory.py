"""Plan-only persistence review. No guest access, run discovery or recovery decisions."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from state_contracts import APPLICATIONS

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'image/profiles'), str(ROOT / 'qualification/journey_core')]
from full_selection import selection as full_selection
from providers import check_integrated_projection

PROFILES = ('canonical', 'full-sso', 'workplace')
SITE = 'P0SITE:/'
WORK = 'P0WORK:/work/'
CLASSES = dict(A='authoritative', R='reconstructible', D='disposable', U='unknown-preserve')
RECOVERY = dict(A='Retain original in consistent cut; do not reinitialize',
                U='Preserve original; investigate before any rebuild or retry',
                R='Derive only from intact original dependencies; keep whole cut',
                D='Start empty; never restore expired authority')
NATIVE = 'Content loss may go undetected; check native state before admitting writes'
REFUSE = 'Original required on return; stop and recover rather than reissue'


def projection(profile):
    if profile not in PROFILES:
        raise ValueError('unknown selection')
    selection = ROOT / ('workplace/tests/stack-workplace.json' if profile == 'workplace'
                        else 'release/p0-canonical-full.json')
    raw = json.dumps(full_selection()).encode() if profile == 'full-sso' else selection.read_bytes()
    # The wrapper can download its distribution before --offline takes effect. Keep the
    # check runner's catalog separate from journey_core's module of the same name.
    subprocess.run([sys.executable, '-IB', '-c',
                    "import sys; sys.path.insert(0, 'checks'); from runner import missing; "
                    "sys.exit('need cached Gradle wrapper and Java' if missing('gradle') else 0)"],
                   cwd=ROOT, check=True, timeout=30)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'selection.json'
        path.write_bytes(raw)
        data = subprocess.check_output([ROOT / 'gradlew', '--offline', '--console=plain', '-q',
                                        ':describeGuestState', '-PstateSelection=' + str(path)],
                                       cwd=ROOT, timeout=300)
    return json.loads(data), hashlib.sha256(raw).hexdigest()


class Inventory:
    def __init__(self, plan):
        self.plan = plan
        self.products = plan['products']
        self.items = []
        self.gaps = []
        self.roots = {}
        self.readers = defaultdict(list)
        for owner, product in self.products.items():
            for volume in product['volumes']:
                name = volume['id']
                if name in self.roots:
                    raise ValueError('ambiguous root: ' + name)
                self.roots[name] = owner
            for unit, process in product['processes'].items():
                for mount in process['mounts']:
                    self.readers[mount['volume']].append(unit)
        if self.readers.keys() - self.roots.keys():
            raise ValueError('unresolved volume mount')

    def add(self, owner, name, storage, kind, init, missing, verify, depends=(), lifecycle='persistent', **extra):
        if not all((owner, name, storage, init, missing, verify)):
            raise ValueError('incomplete state contract')
        self.items.append(dict(owner=owner, name=name, storage=storage, classification=CLASSES[kind],
                               initialization=init, lifecycle=lifecycle, missing=missing, recovery=RECOVERY[kind],
                               dependsOn=sorted(set(depends)), verify=verify, reboot='unverified',
                               restore='unverified', **extra))

    def site(self):
        for path, name, init, verify in (
            ('site-id + .site-id.sha256', 'site identity', 'site-identity.sh at first commit', 'Compare original UUID and claim'),
            ('commission.policy + inputs/.commission.sha256', 'commissioning choices where enabled', 'commissioning before first render', 'Match original policy and hash'),
            ('initializers/plan.tsv', 'authorized initializer identities', 'prepare-site.sh before identity commit', 'Compare original unit and identity set'),
            ('site-render/complete', 'render recipe and slot commitment', 'site-render.sh first render', 'Check template, policy and slot digests'),
            ('inputs/.pki-started + pki/.complete', 'issuance intent and completion', 'site-pki.sh first issuance', 'Verify original recipe and custody hashes')):
            self.add('site', name, SITE + path, 'A', init, REFUSE, verify, ['original release'])
        self.add('site', 'ext4 filesystem identity', 'P0SITE:filesystem UUID and label', 'A',
                 'disk creation before guest boot', 'Check original disk binding; not the guest site-id',
                 'Compare filesystem identity to independent cut record', ['original disk'])
        self.add('site', 'bounded assurance evidence', SITE + 'ca-history.jsonl{,.pending}', 'A',
                 'first assessment after successful site preparation', 'Prior evidence unavailable; never infer a pass or replay operations',
                 'Compare the independently recorded pre-cut report digest and original site; require a new boot and fresh assessment',
                 ['site identity', 'original release'], 'latest 168 assessments or 4 MiB; no credentials')
        self.add('site', 'commissioned assurance subjects', SITE + 'ca-claims/*.actors', 'A',
                 'explicit private site assurance enrollment', 'Never infer the original subjects from a replacement grant',
                 'Compare case, site, plan, subjects and any assignment, Forgejo repository/issue/tag or sibling host/CA/UID/lane pins to the independent enrollment record',
                 ['site identity', 'original release'], 'until reviewed decommissioning; no credentials')
        self.add('site', 'committed assurance reads', SITE + 'ca-claims/*.reads{,.pending}', 'A',
                 'verified returning authentication and original-resource readback', 'Never infer completion or rearm from absence',
                 'Match original enrollment, assessment, boot and intent; preserve pending and unresolved records without replay',
                 ['commissioned assurance subjects'], '168 completed reads per enrollment, 64 KiB plus one publication slot; no credentials')
        self.add('site', 'unresolved assurance operations', SITE + 'ca-claims/*.inflight', 'A',
                 'before a returning login or a permitted synthetic write', 'Never use absence after restore as authority to retry',
                 'Reconcile the site, issuer sessions or native decision IDs and outstanding effects before issuing new grants',
                 ['site identity', 'original release'], 'until verified completion or independent reconciliation; no credentials')
        self.add('site', 'synthetic guard permit receipt', SITE + 'ca-claims/crowdsec.native-decisions.{last,pending}', 'A',
                 'completion of a one-use synthetic guard permit', 'A lost receipt does not imply an unused site',
                 'Compare the original permit digest, native IDs, expiry and removal; do not replay or promote a pending receipt',
                 ['site identity', 'original release'], '168 completions in one 96 KiB receipt and one bounded publication slot; no credentials')
        self.add('site', 'Services engine metadata outside image layers', SITE + 'oci-canonical', 'U',
                 'guest container setup', NATIVE, 'Compare realized units, volumes and image identities', ['original release'])
        self.add('site', 'OCI image layers', SITE + 'oci-canonical', 'R', 'guest image load',
                 'Requires matching release image archives', 'Match image IDs after reload', ['original release'])
        self.add('site', 'cold archive recovery identity and claim', 'external:identity.agekey, claim.json, recipient.json, recovery-binding.json',
                 'A', 'cold-site launcher before first boot when enabled', 'Cannot decrypt without original private identity',
                 'Restore isolated copy using pinned recipient and compare raw cut digest', ['filesystem UUID'], 'archive lifetime')
        requirements = defaultdict(list)
        for name, row in self.plan['inputs'].items():
            for consumer in row['consumers']:
                requirements[consumer].append(name)
        for owner, product in self.products.items():
            for unit, process in product['processes'].items():
                if process['initializer']:
                    self.add(owner, unit, SITE + 'initializers/p0v3-vm-' + unit + '.{started,completed}', 'A',
                             'initializer.sh begin before execution; complete after native sync',
                             'One receipt refuses; both absent may admit replay (I2)',
                             'Compare both identities and original native effects without rerunning',
                             ['initializers/plan.tsv', *process['requires'], *requirements[unit]],
                             'once per original site', category='journal')

    def inputs(self):
        slots = defaultdict(list)
        for name, row in self.plan['inputs'].items():
            source = row['source']
            if source in ('release', 'release-oci'):
                continue  # Retained in structural graph; not site state.
            deps = list(row['references'])
            kind, missing = 'R', REFUSE
            location = SITE + 'inputs/' + name
            if source == 'site-render':
                for ref in deps:
                    fmt, key = ref.split(':', 1)
                    if fmt not in ('policy', 'json-pem') and not fmt.startswith('vapid-'):
                        slots[key].append(name)
                deps.append('site-render/complete')
            elif source == 'native-handoff':
                kind = 'A'
                deps.append('mastodon-bootstrap')
                missing = 'Reconcile original native account and token transfer; do not mint replacements'
            elif source != 'site-pki':
                kind, location, missing = 'U', 'unresolved:' + name, 'Confirm producer in compiled inputs.tsv'
                self.gaps.append('Pre-OCI input: ' + name)
            if row['purpose'] == 'BOOTSTRAP' and kind == 'R':
                missing = 'Retirement requires all original consumer receipts; otherwise refuse'
            self.add(row['owner'], name, location, kind, source, missing,
                     'Check original binding, permissions and consumer access or authorized retirement',
                     deps, row['purpose'], category='input', consumers=row['consumers'])
        for key, outputs in sorted(slots.items()):
            self.add('site', key, SITE + 'site-render/slots/' + key, 'A', 'first render, random slot', REFUSE,
                     'Check original commitment and every dependent rendering', ['commission policy', 'original templates'],
                     category='slot', outputs=outputs)
        if any(ref.startswith('vapid-') for row in self.plan['inputs'].values() for ref in row['references']):
            self.add('mastodon', 'VAPID key and receipt', SITE + 'site-vapid/', 'A', 'site-vapid.sh', REFUSE,
                     'Compare public key and original render commitment', ['site-render/complete'])
        for authority in sorted({i['authority'] for i in self.plan['identities']} - {'-'}):
            self.add('site', 'CA ' + authority, SITE + 'pki/' + authority + '/ca{,-key}.pem', 'A', 'site-pki.sh',
                     REFUSE, 'Compare pinned root and key pairing', ['issuance intent'], category='authority')
        for identity in self.plan['identities']:
            auth = identity['authority']
            self.add('site', identity['id'], SITE + 'pki/' + identity['id'] + '/', 'A', 'site-pki.sh', REFUSE,
                     'Verify original public key, usage and applicable certificate chain',
                     ['issuance intent'] if auth == '-' else ['CA ' + auth], category='identity', usage=identity['usage'])

    def stores(self, owner, selector):
        product = self.products[owner]
        if selector == 'db':
            stores = {(edge['volume'], edge['database']) for edge in product['databaseAccess']}
            if not stores:
                raise ValueError('missing database: ' + owner)
            return sorted(stores)
        if selector == 'homes':
            homes = [(m['volume'], '') for p in product['processes'].values() for m in p['mounts']
                     if m['target'] == '/home/jovyan']
            if not homes:
                raise ValueError('missing notebook homes')
            return homes
        root, _, database = selector.partition('/')
        return [(root, database)]

    def applications(self):
        covered = set()
        for owner, product in self.products.items():
            deps = product['providers']
            if owner not in APPLICATIONS:
                self.gaps.append('No application semantics: ' + owner)
            contracts = list(APPLICATIONS.get(owner, []))
            if owner == 'searxng' and product['databaseAccess']:
                contracts.append(('db', 'A', 'original corpus.documents rows', 'Compare source URLs, titles and contents'))
            if owner == 'seafile' and 'onlyoffice' in self.products:
                self.add(owner, 'p0_office_callbacks pending and done intents', SITE + 'volumes/mariadb#seahub_db',
                         'A', 'OfficeRuntime schema setup and pre-save intent', 'Unknown save outcome; do not replay',
                         'Match operation keys to saved file versions and rule out duplicate callbacks',
                         ['onlyoffice', 'seafile-state', 'mariadb'], 'through reconciliation and expiry')
            for selector, kind, name, verify in contracts:
                if selector in ('memory', 'external', 'client') or selector.startswith('site:'):
                    storage = SITE + selector[5:] if selector.startswith('site:') else selector + ':' + owner
                    self.add(owner, name, storage, kind, 'client or operator provisioning' if kind == 'A' else 'on use',
                             'Re-establish session or warm cache' if kind == 'D' else REFUSE, verify, deps,
                             'volatile' if kind == 'D' else 'persistent')
                    continue
                for root, db in self.stores(owner, selector):
                    provider = self.roots[root]
                    if provider not in [owner, *deps]:
                        raise ValueError('unexpected provider: ' + provider)
                    covered.add(root)
                    edges = [e for e in product['databaseAccess'] if e['volume'] == root and e['database'] == db]
                    if db and not edges:
                        self.gaps.append(f'I1: {owner} uses {provider}/{db} without databaseAccess')
                    writers = [e['consumer'] for e in edges] if db else self.readers[root]
                    init = 'manual task' if product['manual'] else 'native bootstrap and subsequent application writes'
                    location = SITE + 'volumes/' + root + ('#' + db if db else '')
                    self.add(owner, name, location, kind, init,
                             NATIVE if kind != 'D' else 'Service must recreate on start', verify,
                             [*deps, *writers, *(e['credentialFile'] for e in edges)],
                             lifecycle='process' if kind == 'D' else 'persistent',
                             category='database' if db else 'application', provider=provider)
                    if owner == 'searxng' and db == 'corpus':
                        self.add(owner, 'documents.search generated vector', location, 'R',
                                 'GuestPostgres generated column from title and content', 'Search may omit known documents',
                                 'Compare generated vectors and known hits against source rows', ['documents.title', 'documents.content'])
        for root, owner in sorted(self.roots.items()):
            # No inference that a whole root is disposable, even when its only known use is cache.
            if root not in covered:
                self.gaps.append('Unclassified volume contents: ' + root)
            self.add(owner, root, SITE + 'volumes/' + root, 'U', 'prepare-site.sh creates root on first install',
                     'Missing root refused; empty directory can pass (I3)',
                     'Check original ownership, mounts and native contents', self.readers[root], category='volume')


def workplace(state):
    def add(name, location, kind, init, missing, verify, *deps, lifecycle='persistent'):
        state.add('workplace', name, location, kind, init, missing, verify, deps, lifecycle)

    home = WORK + 'home/<account>/'
    lanes = home + '.local/share/worklane/'
    lane = lanes + '<uuid>/'
    add('issuer/subject → account, UID and enabled status', WORK + 'accounts.json', 'A', 'guest/enroll.py admission',
        'Roster read fails; never replace with empty roster', 'Compare original subject, UID, enabled and suspended users',
        'keycloak', 'ssh/policy.json')
    add('local passwd, subuid/subgid and principal projections', 'guest:/etc + /run/workplace/principals/', 'R',
        'guest/accounts.py at boot', 'No login until projections agree', 'Compare UID ranges and disabled-user denial',
        'accounts.json', 'original homes', lifecycle='boot')
    add('account home and storage projects', home, 'A', 'first admission only', 'Returning home must already exist',
        'Verify ownership, project isolation and original files', 'accounts.json')
    add('static certificate fixture authorization', WORK + 'ssh/initial-homes', 'A', 'disposable static_homes.py fixture only',
        'Absence does not authorize home creation', 'Verify one-time consumption without rearming',
        'accounts.json', lifecycle='single use, test only')
    add('dedicated assurance SSH subjects', WORK + 'peer/assurance.json', 'A', 'independent assurance commissioning',
        'No Services SSH access without exact enabled account bindings',
        'Match both dedicated issuer/subject and UID pins; deny ordinary and suspended principals',
        'accounts.json', 'ssh/user_ca.pub', 'peer/ca.pem')
    add('SSH host key, trusted user CA and enrollment policy', WORK + 'ssh/{host,user_ca.pub,policy.json}', 'A',
        'privileged provisioning', REFUSE, 'Check pinned host fingerprint and reject unauthorized principals', 'issuer keys')
    add('SSH certificate signing authority', 'external:workplace-ssh-ca (lab only: /work/ssh/disposable_ca)', 'A',
        'privileged credential provisioning', 'Cannot sign new admissions', 'Validate new short-lived certificate against pinned CA',
        'ssh/user_ca.pub')
    add('peer trust anchor and optional network policy', WORK + 'peer/{ca.pem,network.json}', 'A', 'private link setup',
        'Missing CA can leave new lanes offline; compare retained container settings',
        'Compare peer root and permitted routes; deny unapproved egress', 'caddy')
    add('rootless Podman images, metadata, labels and container identity', home + '.local/share/containers/', 'A',
        'worklane create', 'Empty container list can skip retained lanes (I4)',
        'Reconcile owner, UUID, profile and container inventories in both directions', 'accounts.json', 'subuid/subgid')
    add('lane UUID and private files', lane + 'home/', 'A', 'worklane create', 'Selected lane refuses missing home',
        'Compare UUID, private file digest and cross-user denial', 'Podman labels')
    add('desired running state', lane + 'active', 'A', 'worklane start/stop', 'Absence interpreted as stopped',
        'Active lanes return and stopped lanes stay stopped', 'Podman labels', 'lane UUID')
    add('pending stopped-lane replacement', lanes + 'replace.json', 'A', 'replacement intent before container swap',
        'Without journal, pending or previous containers need inspection', 'Reconcile old and new IDs without starting or deleting home',
        'Podman labels', 'lane UUID', lifecycle='pending through reconciliation')
    add('workload actor binding', WORK + 'actors/', 'A', 'guest/workload.py commission',
        'Return must not rebind', 'Match lane UUID, owner and original signed subject', 'accounts.json', 'keycloak', 'lane UUID')
    add('original Matrix store password and device grant custody', 'external:private device credentials', 'A',
        'independent Matrix admission', 'New access alone cannot open the original encrypted store',
        'Unlock original device; reauthorize expired access rather than replaying it', 'matrix-authentication-service')
    add('Matrix device binding, encryption DB and ratchets', lane + 'home/.local/share/p0/matrix/', 'A',
        'clients/messaging.py first device initialization', 'Cannot assume history decrypts on a new device',
        'Decrypt original encrypted event on retained device', 'synapse', 'original device credential and pickle key')
    add('public actor projection', 'runtime:/etc/workplace-actor/identity.json', 'R', 'verified actor delivery',
        'No actor identity until revalidated', 'Check public identity matches signed subject and lane',
        'actors/', 'verified proof', lifecycle='session')
    add('enrollment challenges, provider and application leases',
        'tmpfs:/run/workplace/ + /run/user/<uid>/worklane/<uuid>/ + /run/p0-grants/', 'D', 'fresh authenticated delivery',
        'No usable grant until reauthorized', 'Deny stale grants and check fresh projection is lane-scoped',
        'actors/', 'accounts.json', lifecycle='session or lease')
    add('native account IDs and pending creations', 'external:controller principals.json and bindings/*.json', 'A',
        'principals.py reserve before create', 'No lookup-time provisioning; reconcile pending operations',
        'Compare issuer, subject, origin and immutable native ID', 'keycloak', 'native application')
    add('paired generation selector, cut and stopped receipts', 'external:integrity generation store', 'A',
        'generation.py exclusive claim and stopped publication', 'Missing selector is not a new installation',
        'Match both disk digests, roots, stopped attempt and selected cut', 'P0SITE', 'P0WORK', lifecycle='paired rehearsal')
    add('sealed device fixture, private bindings, archive identity and independent pack digest',
        'external:integrity archive and operator custody', 'A', 'archive.py pack; device.age when selected',
        'Missing pins or keys invalidate corresponding recovery evidence',
        'Verify pack and read original device question without publishing secrets', 'paired cut', lifecycle='paired rehearsal')


def inventory(plan, profile):
    state = Inventory(plan)
    state.gaps.extend(['I2: lost receipt pairs can resemble never-started initializers',
                       'I3: storage-root checks do not establish content continuity',
                       'I5: verify native return guards against emitted INSTALL units',
                       'Base template references exclude commissioning-time alternatives'])
    state.site()
    state.inputs()
    state.applications()
    if profile == 'workplace':
        state.gaps.append('I4: compare retained lane homes against Podman inventory')
        workplace(state)
    return dict(schema=1, profile=profile, scope='pre-OCI base templates, not commissioned state',
                releaseCredit=False, graph=plan, items=state.items, gaps=state.gaps,
                counts=Counter(row['classification'] for row in state.items))


def attach(report, profile):
    plan, digest = projection(profile)
    if profile == 'full-sso':
        check_integrated_projection(plan)
    state = inventory(plan, profile)
    state['selectionSha256'] = digest
    state['planSha256'] = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    state['inventorySha256'] = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
    report['persistence'] = state
    for owner, product in report['products'].items():
        product['stateItems'] = [i for i, row in enumerate(state['items']) if row['owner'] == owner]


def render(state, focus):
    print(f"\nPersistence: {state['profile']} — {state['scope']}; reboot and restore unverified")
    for row in state['items']:
        if focus and row['owner'] != focus:
            continue
        print(f"  {row['owner']} / {row['name']} [{row['classification']}] {row['storage']}")
        if focus:
            print(f"    {row['initialization']} ({row['lifecycle']}); depends on: {', '.join(row['dependsOn']) or '—'}")
            print(f"    Missing: {row['missing']}. {row['recovery']}. Verify: {row['verify']}")
    for gap in state['gaps']:
        print('  Review:', gap)

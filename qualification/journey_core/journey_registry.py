"""Discover app-owned contracts without importing clients, reading credentials or starting guests."""
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re

from journey_routes import host

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
JOURNEYS = HERE.parent/'journeys'
TERMINAL = ('qbittorrent', 'web')
# Independent pre-migration guard: ordered (service, client, minimum TLS names).
# Never infer scoring coverage from a status field, test result or installed APK.
REVIEWED = 'c5085fb5143ed72cf79400ac92f3b1ba7b14819ac659f34c78955ff028ded322'


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('duplicate journey key')
    return result


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def names(values):
    if not isinstance(values, list) or not values or not all(isinstance(v, str) and re.fullmatch('[a-z0-9-]+', v) for v in values) or len(set(values)) != len(values):
        raise ValueError('expected distinct behavior labels')
    return tuple(values)


def check_file(app, script):
    path = JOURNEYS/app/script
    if not re.fullmatch(r'[a-z0-9_-]+\.(?:cjs|py)',script) or path.is_symlink() or not path.is_file():
        raise ValueError('missing journey driver: '+app)


def validate(app, spec, graph):
    if (type(spec['version']) is not int or spec['version'] != 1 or 'sso' not in graph
            or ('direct' in spec) != ('direct' in graph) or 'web' not in spec['clients']):
        raise ValueError('unsupported journey version or entry: '+app)
    for key in ('fixture','independentFixture','scopedFixture'):
        if key in spec: names([spec[key]])
    if 'requires' in spec: names(spec['requires'])
    if not re.fullmatch('[a-z_]+', spec['entry']):
        raise ValueError('unrecognized entry type')
    if graph.get('parent') and spec['entry'] != 'via_'+graph['parent'].replace('-','_'):
        raise ValueError('incorrect parent entry')
    for entry in (spec,spec.get('direct',{})):
        if 'args' in entry and (not isinstance(entry['args'],list) or
                not all(re.fullmatch(r'[a-z0-9.-]+',arg) for arg in entry['args'])):
            raise ValueError('unexpected client argument')
        if 'seconds' in entry and (type(entry['seconds']) is not int or not 0 < entry['seconds'] <= 1500):
            raise ValueError('invalid journey timeout')
        if 'fixture' in entry: names([entry['fixture']])
    ids = set()
    for client, item in spec['clients'].items():
        if client not in {'web', 'web-importer', 'stock-android'}:
            raise ValueError('unsupported client')
        if client == 'stock-android':
            if not re.fullmatch(r'[a-zA-Z0-9._-]+\.apk',item['apk']) or not item['driver'].endswith('.py'):
                raise ValueError('invalid APK binding')
        elif not item.get('driver',spec['script']).endswith('.cjs'):
            raise ValueError('expected a browser driver')
        if (app,client) != TERMINAL:
            names(item['labels'])
        check_file(app, item.get('driver', spec['script']))
        if not 0 < item.get('seconds', spec['seconds']) <= 1500:
            raise ValueError('invalid journey timeout')
    if 'idle' in spec:
        idle = spec['idle']
        if app!='keycloak' or idle['waitSeconds']!=1030 or idle['seconds']!=1300 or idle['labels']!=['auth']:
            raise ValueError('invalid scoped idle probe')
        check_file(app, idle['driver'])
    extra = [spec[k] for k in ('directPhone', 'direct', 'idle') if 'behavior' in spec.get(k, {})]
    for item in [*spec['clients'].values(), *extra]:
        names(item['effects']); names(item['witnesses'])
        if 'ssoOnly' in item and not set(names(item['ssoOnly'])) < set(item['witnesses']):
            raise ValueError('invalid direct witness subset')
        names([item['behavior']])
        if item['behavior'] in ids:
            raise ValueError('duplicate behavior')
        ids.add(item['behavior'])
    if 'direct' in spec:
        check_file(app, spec['direct'].get('script', spec['script']))
    if 'directPhone' in spec:
        if 'direct' not in spec or 'stock-android' in spec['clients']:
            raise ValueError('ambiguous direct phone fixture')
        check_file(app, spec['directPhone']['driver'])
    if 'repeat' in spec:
        pair = spec['repeat']
        names(pair['witnesses']); names([pair['setup'],pair['read']])
        if ids.intersection((pair['read'], pair['setup'])) or pair['effect'] not in ('fixture-write','fixture-session'):
            raise ValueError('invalid repeat contract')
        check_file(app, 'pilot.cjs')
        check_file(app, 'readback.cjs')
    for key, value in spec.get('settings', {}).items():
        if not re.fullmatch('PW_[A-Z_]+_MODE|PW_(FINANCE_CONTROLS|ISSUER_GENERATED|SOGO_DELIVERY)|ERP_SUITE', key) or not re.fullmatch('[a-z0-9-]+', value):
            raise ValueError('invalid driver mode')


@lru_cache(maxsize=1)
def inventory():
    graph = read(ROOT/'graph/resources/fragments/guest-auth-catalog.json')
    fragments = read(ROOT/'release/p0-canonical-full.json')['fragments']
    products = {ref.split('/')[1]: graph[ref] for ref in fragments}
    if len(products) != len(fragments):
        raise ValueError('duplicate selected product')
    definitions = {file.parent.name: read(file) for file in JOURNEYS.glob('*/journey.json')}
    if set(definitions) != {app for app, module in products.items() if 'sso' in module}:
        raise ValueError('selected graph and journey definitions differ')
    for app, spec in definitions.items():
        validate(app, spec, products[app])
    if sorted(x['order'] for x in definitions.values()) != list(range(len(definitions))):
        raise ValueError('missing or duplicate suite order')
    ordered = dict(sorted(definitions.items(), key=lambda item:item[1]['order']))
    return products, ordered


def labels(case):
    app, client = case
    return tuple(inventory()[1][app]['clients'][client]['labels'])


@lru_cache(maxsize=2)
def required_cases(terminal=False):
    cases = tuple((app, client) for app, spec in inventory()[1].items() for client in spec['clients'])
    scored = tuple(case for case in cases if case != TERMINAL) + (TERMINAL,)
    witness = [(a,c,sorted(host(h,'disposable') for h in ('auth',*labels((a,c)))) if (a,c)!=TERMINAL else []) for a,c in scored]
    if hashlib.sha256(json.dumps(witness,separators=(',',':')).encode()).hexdigest() != REVIEWED:
        raise ValueError('ordered client or transport baseline changed; review required')
    return scored if terminal else cases


@dataclass(frozen=True)
class Driver:
    suite: str
    script: str
    seconds: int
    args: tuple
    settings: tuple


def binding(case, mode='sso', *, integrated=True):
    app, client = case
    spec = inventory()[1][app]
    if mode not in ('direct','sso') or (mode=='direct' and (integrated or 'direct' not in spec)):
        raise ValueError('unsupported journey mode')
    direct = mode=='direct'
    override = spec['direct'] if direct else {}
    phone = client=='stock-android'
    if client=='idle':
        if direct or 'idle' not in spec:
            raise ValueError('disposable issuer diagnostic only')
        item = spec['idle']
    else:
        item = spec['directPhone'] if direct and phone and 'directPhone' in spec else spec['clients'][client]
    suite = override.get('fixture', spec['fixture']) if integrated or direct else spec.get('scopedFixture',spec['fixture'])
    script = item.get('driver',override.get('script', spec['script']))
    args = () if phone else tuple(override.get('args',spec.get('args',())))
    seconds = item.get('seconds',override.get('seconds',spec['seconds']))
    settings = dict(spec.get('settings',{}))
    if direct:
        settings = {key:'direct' for key in settings if key.endswith('_MODE')}
        if app=='erpnext': settings['ERP_SUITE']=suite
        if app=='firefly-iii': settings['PW_FINANCE_CONTROLS']='0'
    if not integrated and app=='mailserver' and not direct:
        settings['PW_SOGO_DELIVERY']='sso'
    if phone or (integrated and app=='livekit'):
        seconds = 1500
    return Driver(item.get('fixture',suite),script,seconds,args,tuple(settings.items()))


def scoped_case(journey, mode):
    """Resolve one application behavior, independent of installed health."""
    app, _ = journey.split('.',1)
    spec = inventory()[1].get(app)
    if spec is None:
        raise ValueError('unknown assurance application')
    matches = []
    clients = list(spec['clients'])
    if mode=='direct' and 'directPhone' in spec:
        clients.append('stock-android')
    for kind in clients:
        case = app,kind
        driver = binding(case,mode,integrated=False)
        if behavior(case,mode=='direct',driver)['id']==journey:
            if kind=='stock-android' and kind not in spec['clients']:
                raise ValueError('stock phone requires its commissioned public TLS origin')
            matches.append((case,driver))
    if len(matches)!=1:
        raise ValueError('no unique journey for the selected authentication mode')
    return matches[0]


def behavior(case, direct, driver):
    """Resolve client, effects and witnesses identically for CA and fresh journeys."""
    app, client = case
    spec = inventory()[1][app]
    alternate = spec.get('direct', {}) if direct else {}
    if 'behavior' in alternate:
        item = alternate
    elif direct and client == 'stock-android' and 'directPhone' in spec:
        item = spec['directPhone']
    else:
        item = spec['clients'][client]
    excluded = item.get('ssoOnly', []) if direct else []
    witnesses = [w for w in item['witnesses'] if w not in excluded]
    if not witnesses:
        raise ValueError('no independent witness')
    effects = list(item['effects'])
    if client == 'stock-android' and 'enroll-device' not in effects:
        effects.append('enroll-device')
    if app == 'livekit':
        effects.append('private-rtc')
    kind = client if driver.script.endswith('.cjs') or client == 'stock-android' else 'native'
    return dict(id=app+'.'+item['behavior'], client=kind, effects=effects, witnesses=witnesses,
                labels=alternate.get('labels', item.get('labels', [])))


def apk_names():
    return {app:spec['clients']['stock-android']['apk'] for app,spec in inventory()[1].items() if 'stock-android' in spec['clients']}

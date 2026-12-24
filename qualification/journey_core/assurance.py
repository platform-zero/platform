"""Build the Services CA inventory from resolved intent, never from observed health."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1]/'workplace/tests')]
from journey_registry import ROOT, behavior, binding, inventory, read, required_cases
from workplace_plan import PROCESS, inventory as native_cases


def functional(auth, workplace):
    products, specs = inventory()
    providers = read(HERE/'providers.json')
    if products.keys()-specs.keys() != providers.keys():
        raise ValueError('unclassified provider')
    refs = set(read(ROOT/'release/p0-canonical-full.json')['fragments'])
    fragments = auth['fragments']
    if (auth['mode'] not in ('sso', 'direct') or not fragments or len(set(fragments)) != len(fragments)
            or not set(fragments) <= refs or not auth['journeys'].keys() <= refs):
        raise ValueError('unknown CA deployment')
    installed = {ref.split('/')[1] for ref in fragments}
    tiers = {ref.split('/')[1]:tier for ref,tier in auth['journeys'].items()}
    for app in tiers.keys()-installed:
        if not products[app].get('providedByParent') or products[app]['parent'] not in installed:
            raise ValueError('journey outside selection')
    rows = []
    for app, client in required_cases(True):
        if app not in tiers:
            continue
        spec = specs[app]
        parent = products[app].get('parent')
        direct = auth['mode']=='direct' or 'native' in (tiers[app], tiers.get(parent))
        if direct and 'direct' not in spec:
            raise ValueError('unavailable direct journey')
        mode = 'direct' if direct else 'sso'
        clients = [client]
        if direct and client=='web' and 'directPhone' in spec:
            clients.append('stock-android')
        for kind in clients:
            case = (app, kind)
            row = behavior(case, direct, binding(case, mode, integrated=not direct))
            rows.append(dict(row, auth=mode))
    for app in sorted(installed & providers.keys()):
        rows.append(dict(id='provider.'+app, client='provider', witnesses=providers[app]['checks']))
    if workplace:
        rows.extend(dict(id='workplace.'+key, client='lifecycle', witnesses=steps)
                    for key,steps in PROCESS.items())
        for case in native_cases():
            app = case['id'].split('.')[0]
            if {'matrix':'element','stalwart':'mailserver'}.get(app,app) in tiers:
                rows.append(dict(id='workplace.'+case['id'], client='native', witnesses=case['requires']))
    if len({row['id'] for row in rows}) != len(rows):
        raise ValueError('duplicate assurance case')
    return rows


def readiness(source, unit):
    # RuntimeQuadlets.word emits JSON-compatible quoted words, with systemd
    # dollar and percent escaping. Do not invoke a shell to expand them.
    prefix = 'ExecStartPost=/usr/libexec/p0/guest-ready '+unit+' '
    lines = [line[len(prefix):] for line in source.splitlines() if line.startswith(prefix)]
    if not lines:
        return []
    line, = lines
    decoder = json.JSONDecoder()
    args = []
    while line:
        value, end = decoder.raw_decode(line)
        if not isinstance(value, str):
            raise ValueError('unexpected readiness argument')
        args.append(value.replace('$$','$').replace('%%','%'))
        line = line[end:].lstrip()
    if len(args)<2 or args[0] not in ('http','exec') or not args[1]:
        raise ValueError('unknown readiness contract')
    if args[0]=='http' and (len(args)!=3 or not re.fullmatch('[0-9]{1,5}', args[1]) or
                            not 1 <= int(args[1]) <= 65535 or not re.fullmatch('/[a-zA-Z0-9/_.-]*', args[2])):
        raise ValueError('invalid HTTP readiness contract')
    return args


def search_rows(bundle, rows, initializers):
    # The same gateway tier is used for two incompatible deployments. A
    # public adapter must never receive the private corpus probe or vice versa.
    local, native = 'searxng.search-local', 'workplace.searxng.real-search'
    if rows is None or not any(row['id']==local for row in rows):
        return rows
    settings = (bundle/'site-templates/searxng-settings.yml').read_bytes().splitlines()
    web = b'# P0 search: upstream-web-v2' in settings
    corpus = b'    engine: p0_corpus' in settings
    if web==corpus or corpus!=('p0v3-vm-corpus-db-init' in initializers):
        raise ValueError('ambiguous deployed search transport')
    if corpus:
        return [row for row in rows if row['id']!=native]
    # A dedicated search-lanes fixture can commission the two service
    # accounts without enrolling the whole Workplace test roster.
    realm = read(bundle/'site-search-templates/identity-realm.json')
    clients = {c['clientId'] for c in realm['clients'] if c.get('serviceAccountsEnabled') and c.get('enabled')}
    lanes = {'p0-search-research','p0-search-parked'}
    if clients & lanes and not lanes <= clients:
        raise ValueError('partial native search roster')
    selected = [row for row in rows if row['id']!=local]
    if lanes <= clients and not any(row['id']==native for row in selected):
        case, = [case for case in native_cases() if 'workplace.'+case['id']==native]
        selected.append(dict(id=native,client='native',witnesses=case['requires']))
    return selected


def projection(bundle):
    policy = (bundle/'site-policy.list').read_text().splitlines()
    auth = bundle/'auth-plan.json'
    rows = functional(read(auth), 'workplace-roster' in policy) if auth.exists() else None
    units = []
    initializers = {line.split('\t')[0] for line in (bundle/'initializers.tsv').read_text().splitlines()}
    services = (bundle/'services.list').read_text().splitlines()
    if len(set(services))!=len(services) or not {u+'.service' for u in initializers} <= set(services):
        raise ValueError('invalid assurance service inventory')
    for service in services:
        unit = service.removesuffix('.service')
        if not service.endswith('.service') or not re.fullmatch(r'p0v3-vm-[a-z][a-z0-9-]{0,39}',unit):
            raise ValueError('unknown unit identity')
        if unit in initializers:
            continue
        source = (bundle/'units'/(unit+'.container')).read_text()
        units.append(dict(name=unit, readiness=readiness(source, unit)))
    if (bundle/'domain.json').is_file():
        units.append(dict(name='p0-domain-edge', readiness=[]))
    if (rows and 'chore-native-roster' in policy and
            {u['name'] for u in units}=={'p0v3-vm-'+s for s in ('donetick','postgres','caddy')} and
            any(r['id']=='donetick.complete-task' and r['auth']=='direct' for r in rows)):
        # An additional reader on the private direct profile, never a substitute
        # for the completion, invitation, visitor or stock-phone contracts.
        repeat=inventory()[1]['donetick']['repeat']
        rows.append(dict(id='donetick.'+repeat['read'],client='restricted-read',auth='direct',
                         effects=['read'],witnesses=repeat['witnesses']))
    if rows:
        import forgejo_read
        if forgejo_read.applicable(units,rows):rows.append(forgejo_read.CONTRACT.copy())
    return dict(schema=1, units=units, functional=search_rows(bundle,rows,initializers))


if __name__ == '__main__':
    print(json.dumps(projection(Path(sys.argv[1])), sort_keys=True))

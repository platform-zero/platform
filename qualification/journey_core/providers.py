"""Offline checks of provider wiring. No client credit and no lifecycle operations."""
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from journey_registry import HERE, ROOT, inventory, names, read

METADATA = read(HERE/'providers.json')
FRAGMENTS = ROOT/'graph/resources/fragments'


def check_provider(app, fragment):
    """Check the actual install/restore split, including the state mounted on restart."""
    expected = METADATA[app]
    names(expected['checks'])
    main = expected['process']
    processes = {p['id']:p for p in fragment['processes']}
    installing = fragment['install']['processes']
    restoring = fragment['restore']['processes']
    if (len(processes) != len(fragment['processes']) or set(installing) != processes.keys()
            or len(installing) != len(processes) or restoring != [main] or main not in processes
            or {key for key,p in processes.items() if not p.get('oneShot')} != {main}):
        raise ValueError('unexpected provider bootstrap or restore process: '+app)
    overrides = fragment['restore'].get('processOverrides', {})
    if app == 'mastodon-rss-publisher':
        # The restored checkpoint must not cause publication on first start.
        if overrides != {main:{'command':['-I','/usr/local/libexec/p0-rss/publisher.py','serve-disabled']}}:
            raise ValueError('publisher must restore disabled')
    elif overrides:
        raise ValueError('unreviewed restore override: '+app)
    volumes = sorted(v['id'] for v in fragment.get('volumes', []))
    mounts = sorted(v['volume'] for v in processes[main].get('volumes', []))
    if volumes != sorted(expected['volumes']) or mounts != volumes:
        raise ValueError('provider storage policy changed: '+app)
    return dict(installOnly=sorted(set(installing)-set(restoring)),restoreProcess=main,
                stateVolumes=volumes,checks=expected['checks'])


def selected_fragments():
    for ref in read(ROOT/'release/p0-canonical-full.json')['fragments']:
        if not re.fullmatch(r'v[23]/[a-z][a-z0-9-]*/r[1-9][0-9]*',ref):
            raise ValueError('noncanonical fragment')
        yield ref,FRAGMENTS/ref/'fragment.yaml'


@lru_cache(maxsize=1)
def graph():
    # The optional Android RTC virtualenv has grpc, not the system PyYAML
    # parser. Keep the interpreter boundary explicit; don't mix its site-packages
    # with the host's or install anything at runtime.
    try:
        import yaml
    except ModuleNotFoundError as exc:
        if exc.name!='yaml' or __name__=='__main__':
            raise
        parsed = subprocess.check_output(['/usr/bin/python3','-IB',str(Path(__file__).resolve())],
                                         stdin=subprocess.DEVNULL,timeout=20)
        links,contracts = json.loads(parsed)
        return {app:tuple(values) for app,values in links.items()},contracts
    products, definitions = inventory()
    if products.keys()-definitions.keys() != METADATA.keys():
        raise ValueError('unclassified graph provider')
    links, contracts = {}, {}
    for ref,path in selected_fragments():
        _, app, rev = ref.split('/')
        raw = path.read_bytes()
        doc = yaml.safe_load(raw)
        if app in links or doc['product']!=app or str(doc['revision'])!=rev[1:]:
            raise ValueError('fragment identity mismatch: '+app)
        deps = doc.get('providers', [])
        if len(set(deps))!=len(deps) or not set(deps)<=products.keys():
            raise ValueError('unresolved fragment provider: '+app)
        links[app] = tuple(deps)
        if app in METADATA:
            contracts[app] = dict(ref=ref,fragmentSha256=sha256(raw).hexdigest(),
                                  **check_provider(app,doc))
    return links, contracts


def check_integrated_projection(plan):
    """Compare independent minimum prerequisites with the full SSO projection."""
    products = plan['products']
    pins = read(ROOT/'release/p0-canonical-full.json')['fragments']
    catalog = inventory()[0]
    # Parent-shipped workers are requested journeys, not standalone deployments.
    standalone = {ref for ref in pins if not catalog[ref.split('/')[1]].get('providedByParent')}
    if (plan['auth']['mode'] != 'sso' or sorted(plan['requestedFragments']) != sorted(pins)
            or sorted(plan['auth']['fragments']) != sorted(standalone)
            or {name: p['ref'] for name, p in products.items()} != {ref.split('/')[1]: ref for ref in standalone}):
        raise ValueError('expected full SSO product cohort')
    for provider, policy in METADATA.items():
        for consumer in policy.get('integratedConsumers', []):
            if provider == 'caddy':
                # The proxy calls the endpoint, not the reverse.
                present = any(link['provider'] == consumer for link in products[provider]['endpointLinks'])
            else:
                present = provider in products[consumer]['providers']
            if not present:
                raise ValueError(f'missing integrated binding: {consumer} / {provider}')


def bindings(rows, profile):
    """Attribute independently expected prerequisites, not every reachable peer.

    Raw imports omit projected clients; resolved imports include reverse ingress
    links to unrelated apps. Neither is a journey traversal. The integrated
    issuer uses Caddy as its front door, not as a Keycloak startup dependency.
    """
    products, contracts = graph()
    users = {name:[] for name in contracts}
    if profile in ('integrated-sso','integrated-domain'):
        links = {name: [] for name in products}
        for provider, policy in METADATA.items():
            if 'integratedConsumers' in policy:
                for consumer in names(policy['integratedConsumers']):
                    if consumer not in links or consumer == provider:
                        raise ValueError('invalid integrated consumer: '+consumer)
                    links[consumer].append(provider)
        for row in rows:
            pending = [row['service'], *row['dependsOn'], *row.get('prepareOnce',{}).get('dependsOn',[])]
            visited = set()
            while pending:
                name = pending.pop()
                if name not in links or name in visited:
                    continue  # capability, or already resolved
                visited.add(name)
                pending.extend(links[name])
            for name in users.keys() & visited:
                users[name].append(row['id'])
    return {name:dict(**record,requiredBy=users[name],attribution='journey-contract',status='contract-only')
            for name,record in contracts.items()}


if __name__=='__main__':
    print(json.dumps(graph()))

"""Join the resolved domain graph and the actual two independent test plans. No score."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/p) for p in ('image/doctor','qualification/journey_core','workplace/tests')]
from inventory import export, fingerprint, require
from providers import FRAGMENTS, graph
from plan import plan
from workplace_plan import manifest

# Only compiler-generated deltas from the fragment process map, never a list of
# services to expect. A different projection requires a separate review.
ADDED = {'corpus-db-init':'searxng','crowdsec-db-init':'crowdsec','donetick-db-init':'donetick',
         'grafana-db-init':'grafana','guard-decisions':'crowdsec','jupyterhub-db-init':'jupyterhub',
         'notelab':'jupyter-notebook','qbittorrent-session':'qbittorrent','recorder-db-init':'homeassistant',
         'rss-db-init':'mastodon-rss-publisher','sogo-session':'sogo'}
REMOVED = {'notebook':'jupyter-notebook','notebook-init':'jupyter-notebook','kopia':'kopia',
           'planka-enroll':'planka'}


def products(inv):
    links,_ = graph()
    mapped = {}
    apps = {}
    for ref in json.loads((ROOT/'release/p0-canonical-full.json').read_bytes())['fragments']:
        source = (FRAGMENTS/ref/'fragment.yaml').read_bytes()
        doc = yaml.safe_load(source)
        product = doc['product']
        apps[product] = dict(ref=ref, fragmentSha256=hashlib.sha256(source).hexdigest(),
                             providers=list(links[product]),units=[],jobs=[])
        for row in doc['processes']:
            require(row['id'] not in mapped)
            mapped[row['id']] = product
    for key, app in REMOVED.items():
        require(mapped.pop(key)==app)
    require(not mapped.keys() & ADDED.keys())
    mapped.update(ADDED)
    require({'p0v3-vm-'+name for name in mapped} == inv['units'].keys())
    for unit in inv['units']:
        apps[mapped[unit.removeprefix('p0v3-vm-')]]['units'].append(unit)
    for name in inv['jobs']:
        apps[name]['jobs'].append(name)
    require(all(app['units'] or app['jobs'] for app in apps.values()))
    return apps


def coverage(inv):
    apps = products(inv)
    human = plan('integrated-sso')
    workplace = manifest()
    cases = {}
    for row in human['selected']:
        require(row['id'] not in cases and row['service'] in apps)
        cases[row['id']] = {key:row[key] for key in ('service','client','contractSha256',
                                                    'driverSha256','roles','effects','witnesses')}
    providers = human['providersNotScored']
    require({r['service'] for r in cases.values()} | providers.keys() == apps.keys())
    native = {}
    for row in workplace['selected']:
        name = row['id'].split('.')[0]
        app = {'matrix':'element','stalwart':'mailserver'}.get(name,name)
        require(app in apps and row['id'] not in native)
        native[row['id']] = dict(service=app,requires=row['requires'])
    pins = lambda p:{k:p[k] for k in ('profile','planSha256','runnerSha256')}
    return dict(schema=1, inventory=fingerprint(inv), planOnly=True, liveAdmitted=[],
                products=apps, human=pins(human), journeys=cases, providers=providers,
                workplace=pins(workplace), native=native, sharedChecks=workplace['sharedChecks'])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain_bundle', type=Path)
    args=parser.parse_args()
    print(json.dumps(coverage(export(args.domain_bundle)), sort_keys=True, indent=2))

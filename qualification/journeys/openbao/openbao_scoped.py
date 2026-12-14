"""Explicit single-action disposable profiles. Neither a suite row nor a VM launcher."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]/'journey_core'
if __name__=='__main__':
    sys.path[:0] = [str(CORE), str(HERE.parents[1]/'full_stack')]
from catalog import selection
from journey_registry import read, names, check_file
from journey_routes import host
from providers import bindings

CASES = read(HERE/'scoped.json')
PROFILES = read(CORE/'profiles.json')


def scoped(profile, behavior, site=None):
    if profile not in ('small-sso','integrated-sso','integrated-domain') or behavior not in CASES:
        raise ValueError('one explicit disposable OpenBao behavior required')
    domain = profile=='integrated-domain'
    expected_site = 'disposable' if domain else 'scoped-arpa'
    if site is not None and site!=expected_site:
        raise ValueError('issuer does not match disposable build')
    item = CASES[behavior]
    client = item['client']
    if (client not in ('web','cli','agent') or item['driver']!=client+'.cjs' or
            item['fixture']!=('parity' if client=='agent' else 'human')):
        raise ValueError('invalid OpenBao binding')
    names(item['witnesses'])
    for script in (item['driver'],'run.cjs'):
        check_file('openbao',script)
    machine = client=='agent'
    full = PROFILES[profile]['scope']=='integrated'
    stack = selection() if full else dict(schemaVersion=2,authMode='sso',fragments=['v3/openbao/r1'])
    stack['disposableOpenBao']=item['fixture']
    row = dict(item, id=behavior, service='openbao', route='private', privateHosts=['bao'],
               requiredHosts=['bao',host('auth',expected_site)], dependsOn=['keycloak','caddy','mailserver','independent-custody'],
               roles=['alice','agent','control'] if machine else ['alice','bob'],
               effects=['native-login','synthetic-cas','explicit-membership','self-revocation'],
               timeout=300, status='custody-required', scored=False)
    files = {}
    for folder in (CORE,HERE):
        for path in sorted(folder.iterdir()):
            if path.suffix not in ('.py','.json','.cjs') or path.name.startswith('test'):
                continue
            if path.is_symlink() or not path.is_file(): raise ValueError('invalid runner input')
            files[str(path.relative_to(CORE.parent))]=sha256(path.read_bytes()).hexdigest()
    digest = lambda value: sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    result = dict(schema=1,profile=profile,site=expected_site,production=False,planOnly=True,
                  selected=[row],runnerSha256=digest(files),providersNotScored=bindings([row],profile),
                  selection=stack,commission=['--disposable-openbao',item['fixture'],
                                              '--full-stack-sso-media' if full else '--decline-qbittorrent-notice'],
                  domainProjection='not-admitted' if domain else 'none')
    return dict(result,planSha256=digest(result))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',choices=('small-sso','integrated-sso','integrated-domain'))
    p.add_argument('behavior',choices=CASES)
    p.add_argument('--selection',action='store_true',help='print just the canonical compiler selection')
    args=p.parse_args()
    profile=scoped(args.profile,args.behavior)
    print(json.dumps(profile['selection'] if args.selection else profile,indent=2))

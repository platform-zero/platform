#!/usr/bin/env python3
"""Offline journey selection. Never opens a fixture, attaches to a site or issues a receipt."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'full_stack'), str(HERE.parent/'journeys/seafile')]
from journey_registry import ROOT, JOURNEYS, TERMINAL, behavior, binding, inventory, read, required_cases
from journey_routes import SITES, host
from providers import METADATA, bindings, selected_fragments
from catalog import CUMULATIVE, case_roster
from domain_mux import PUBLIC, LOCAL, required_hosts
from disposable_vm import fixture_inputs

PROFILES = read(HERE/'profiles.json')


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def procedure_sources():
    """Stage and hash the same procedures, never node_modules or run output."""
    sys.path.insert(0,str(ROOT/'workplace/tests'))
    try:
        from workplace_plan import CYCLE_INPUTS
    finally:
        sys.path.pop(0)
    for name in ('release/p0-canonical-full.json','graph/resources/fragments/guest-auth-catalog.json',
                 'qualification/package.json','qualification/package-lock.json',
                 'image/profiles/full_selection.py','image/ovmf_test.py','image/virtio_mem.py',
                 'image/guest/memory.py','qualification/integrity/component_guest.sh','image/domain/policy.py',
                 'compiler/src/main/resources/runtime/searxng-engines.json',
                 'graph/components/mastodon-rss-publisher/r1/smoke.py',
                 'graph/components/mastodon-rss-publisher/r1/smoke-guest.sh',*CYCLE_INPUTS):
        yield ROOT/name
    directories = [HERE,HERE.parent/'full_stack',
                   *(JOURNEYS/app for app in inventory()[1])]
    for directory in directories:
        for path in directory.iterdir():
            if path.suffix not in {'.py','.cjs','.sh','.rb','.json','.list'} or path.name.startswith('test'):
                continue
            yield path


def runner_manifest():
    # Host-only assembly and evidence dependencies are hashed, never staged.
    host = ('image/build-profile.sh','image/commission-policy.py','image/qbt_notice.py',
                 'image/guest/assurance.go','image/guest/ca-database.py','image/pack-ca.py','image/ca-client.py','image/pack-android.py',
                 'image/build-debian13.sh','image/build-debian13-base.sh','image/disposable_disks.py','image/test-sibling-ovmf.py',
                 'image/tests/sibling-observer.sh','image/tests/assurance-bao.py','image/tests/assurance-bao-coordinated.py','image/tests/assurance-assignment.py','image/tests/assurance-fence.py',
                 'image/tests/assurance-issue-create.py','image/ca_stack.py','release/p0-qual-crowdsec-direct.json',
                 'image/tests/component-observer.sh','image/component_rehearsal.py','image/update-component.py',
                 'image/guest/p0-ca.service','image/guest/p0-ca.timer','image/test-assurance-ovmf.py',
                 'image/guest/p0-site-prepare.service','image/guest/guest-ready.sh','image/assurance_campaign.py','image/tests/assurance-edge.sh',
                 'image/assurance_retention.py','image/assurance_storage.py','image/assurance_coverage.py','image/flight.py','image/domain/certificates.py','image/domain/leaf_link.py','image/domain/cloud.py',
                 'image/domain/guest.py','image/domain/p0-domain-link.service','image/domain/p0-domain-edge.container',
                 'image/domain/install.py','image/guest/rtc-edge-ca.py',
                 'image/guest/prepare-site.sh','image/guest/site-identity.sh','image/guest/site-commission.sh',
                 'image/tests/assurance-observer.sh','image/tests/assurance-decisions.py','image/site_recovery_test_support.py',
                 'image/search_link.py','image/guest/search-link.sh','image/guest/p0-search-link.service',
                 'workplace/tests/search_isolation.py','qualification/integrity/sqlite_audit.py','image/cold-site.py',
                 'image/domain/release_receipt.py','image/domain/verify.py','image/guest_layout.py',
                 'image/profiles/pack.py','image/profiles/compose.py','image/profiles/variants.py')
    files = {}
    for path in (*procedure_sources(), *(ROOT/name for name in host), *(p for _,p in selected_fragments())):
        name = str(path.relative_to(ROOT))
        if name in files or path.is_symlink() or not path.is_file():
            raise ValueError('invalid runner dependency')
        files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def runner_digest():
    return digest(runner_manifest())


def roles(suite):
    if suite in ('decisions','offline-recovery','qbt-direct'):
        return ['private-operator']
    return list(fixture_inputs(suite)[3])


def describe(profile, case, site='disposable'):
    app, client = case
    products, specs = inventory()
    spec = specs[app]
    policy = PROFILES[profile]
    direct = policy['auth']=='direct'
    integrated = policy['scope']=='integrated'
    parent = products[app].get('parent')
    deps = [parent] if parent else []
    if not direct and app!='keycloak': deps.append('keycloak')
    if spec['entry']=='issuer': deps.append('prometheus')
    entry = specs[parent]['entry'] if parent else spec['entry']
    if not direct and entry in ('issuer','gateway_only','scoped_operator_sso','gateway_plus_subject_bound_oidc'):
        deps.append('keycloak-auth-gateway')
    if entry=='app_via_mas': deps.extend(['matrix-authentication-service','synapse'])
    deps.extend(spec.get('requires',[]))
    if not direct: deps.extend(products[app]['sso'].get('requires',[]))
    if not set(deps)<=products.keys(): raise ValueError('unavailable dependency')
    if parent and (parent not in specs or ('direct' if direct else 'sso') not in products[parent]):
        raise ValueError('missing parent route')
    driver = binding(case,'direct' if direct else 'sso',integrated=integrated)
    item = behavior(case, direct, driver)
    labels = item['labels']
    endpoints = labels if direct or case==TERMINAL else ['auth',*labels]
    names = sorted(host(label,site) for label in endpoints)
    if not direct and {host(label,'disposable') for label in endpoints}!=required_hosts(case):
        raise ValueError('profile does not match independent transport policy')
    if case==TERMINAL: route = 'nic-free'
    elif policy['transport']!='domain': route = 'private'
    else: route = 'private' if LOCAL.intersection(names) else 'public'
    suite = spec.get('independentFixture',driver.suite) if integrated else driver.suite
    effects = ['fixture', 'native-login' if direct else 'issuer-enrollment', *item['effects']]
    if case==TERMINAL: deps.append('nic-free-transport')
    if app=='livekit': deps.append('private-media')
    if client=='stock-android': deps.append('publisher-signed-apk')
    checks = item['witnesses']
    source = JOURNEYS/app/driver.script
    return dict(id=item['id'],service=app,client=item['client'],
                entry=spec['entry'] if not direct else ('via-'+parent if parent else 'native'),
                dependsOn=deps,fixture=suite,roles=roles(suite),roster=case_roster(case,**CUMULATIVE) if integrated else 'original',
                route=route,requiredHosts=names,privateHosts=sorted(LOCAL.intersection(names)) if profile=='integrated-domain' else [],
                effects=effects,witnesses=checks,driver=driver.script,driverSha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                timeout=driver.seconds,contractSha256=digest(spec))


def reader_row(profile, app, spec, site):
    policy=PROFILES[profile]
    pair=spec['repeat']
    key=app+'.'+pair['read']
    direct=policy['auth']=='direct'
    labels=spec['direct']['labels'] if direct else spec['clients']['web']['labels']
    if len(labels)!=1: raise ValueError('expected one approved read origin')
    authority=host(labels[0],site)
    if not direct and host(labels[0],'disposable') not in LOCAL|PUBLIC: raise ValueError('unreviewed repeat route')
    live=profile=='live-repeat'
    route='private' if not live or authority in LOCAL else 'public'
    if policy['readers'].get(key)!=route: raise ValueError('unsupported reader route')
    row=dict(id=key,service=app,client='web',entry='existing-session',route=route,
             requiredHosts=[authority],dependsOn=['approved-site','returning-session','owned-resource'],
             effects=['read'],witnesses=pair['witnesses'],status='disabled' if live else 'disposable-only',
             contractSha256=digest(spec),driver='pilot.cjs',
             driverSha256=hashlib.sha256((JOURNEYS/app/'pilot.cjs').read_bytes()).hexdigest())
    if profile=='installed-direct':
        row.update(status='requires-enrollment',dependsOn=['private-direct','pinned-actors','pinned-assignment','returning-grant'])
    elif not live:
        setup = describe(profile,(app,'web'),site)
        row['prepareOnce']=dict(id=app+'.'+pair['setup'],effect=pair['effect'],
                                fixture=setup['fixture'],roster=setup['roster'],roles=setup['roles'],
                                requiredHosts=setup['requiredHosts'],dependsOn=setup['dependsOn'])
    return row


def idle_row(profile, app, spec, site):
    if profile not in ('small-sso','integrated-sso'):
        raise ValueError('idle login needs an isolated SSO fixture')
    item = spec['idle']
    driver = binding((app,'idle'),integrated=profile=='integrated-sso')
    row = describe(profile,(app,'web'),site)
    row.update(id=app+'.'+item['behavior'],driver=driver.script,timeout=driver.seconds,
               driverSha256=hashlib.sha256((JOURNEYS/app/driver.script).read_bytes()).hexdigest(),
               requiredHosts=[host('auth',site)],dependsOn=['private-verification-mailbox'],
               effects=['fixture',*item['effects']],witnesses=item['witnesses'],
               status='diagnostic-only',idleSeconds=item['waitSeconds'],roles=['owner'])
    return row


def plan(profile, requested=(), *, route=None, reads=False, site=None):
    if profile not in PROFILES: raise ValueError('unknown profile')
    if any(key.startswith('openbao.') for key in requested):
        if len(requested)!=1 or reads or route not in (None,'private'):
            raise ValueError('OpenBao requires a separate private custody fixture')
        # Explicit app-owned diagnostic, not a scored client or provider reclassification.
        sys.path.insert(0,str(JOURNEYS/'openbao'))
        try:
            from openbao_scoped import scoped
        finally:
            sys.path.pop(0)
        return scoped(profile,requested[0],site)
    if profile=='installed-direct':
        if site not in (None,'scoped-arpa'): raise ValueError('private assignment site required')
        site='scoped-arpa'
    if site is None: site='disposable'
    if site not in SITES or (site!='disposable' and profile in ('integrated-domain','live-repeat')):
        raise ValueError('unapproved site for this profile')
    if len(set(requested))!=len(requested): raise ValueError('duplicate selection')
    products, specs = inventory()
    if products.keys()-specs.keys()!=METADATA.keys(): raise ValueError('unclassified graph provider')
    reads=reads or profile in ('live-repeat','installed-direct')
    rows, exclusions = [], []
    for case in required_cases(True):
        app,client = case
        spec = specs[app]
        if reads:
            pair = spec.get('repeat') if client=='web' else None
            if not pair or app+'.'+pair['read'] not in PROFILES[profile]['readers']:
                exclusions.append([app,client,'no-restricted-reader']); continue
            row = reader_row(profile,app,spec,site)
        else:
            if profile=='small-direct' and 'direct' not in spec:
                exclusions.append([app,client,'unsupported-direct']); continue
            row = describe(profile,case,site)
        rows.append(row)
        if not reads and client=='web' and 'idle' in spec and app+'.'+spec['idle']['behavior'] in requested:
            rows.append(idle_row(profile,app,spec,site))
        if not reads and profile=='small-direct' and 'directPhone' in spec:
            rows.append(describe(profile,(app,'stock-android'),site))
    if reads and {r['id'] for r in rows}!=PROFILES[profile]['readers'].keys():
        raise ValueError('unknown reader in profile')
    if requested:
        rows = [r for r in rows if r['id'] in requested]
        if {r['id'] for r in rows}!=set(requested): raise ValueError('unknown or unsupported behavior for profile')
    if not rows or len({r['id'] for r in rows})!=len(rows): raise ValueError('empty or ambiguous plan')
    if len({(r['service'],r['client']) for r in rows})!=len(rows):
        raise ValueError('multiple first-use actions on one fixture')
    if route is not None and any(r['route']!=route for r in rows): raise ValueError('unsupported route')
    if profile in ('live-repeat','installed-direct') and any(r['effects']!=['read'] or 'fixture' in r or 'prepareOnce' in r for r in rows):
        raise ValueError('live effect refused')
    providers = bindings(rows,profile)
    runner = runner_digest()
    return dict(schema=1,profile=profile,site=site,planOnly=True,production=False,selected=rows,
                exclusions=exclusions,providersNotScored=providers,runnerSha256=runner,
                planSha256=digest([profile,site,PROFILES[profile],rows,providers,runner]))


def diagnostic(profile, ids, *, site='disposable'):
    if ids and any(key.startswith('openbao.') for key in ids):
        raise ValueError('OpenBao requires its own independent custody admission')
    if profile not in ('integrated-sso','integrated-domain') or not ids:
        raise ValueError('targeting requires explicit integrated behaviors')
    result = plan(profile,ids,site=site)
    if len(result['selected'])>=len(required_cases(True)):
        raise ValueError('expected a focused diagnostic subset')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile',choices=PROFILES)
    parser.add_argument('ids',nargs='*',help='explicit behavior IDs, in any order')
    parser.add_argument('--manifest',action='store_true',help='include repository-relative runner input digests for review')
    parser.add_argument('--reads',action='store_true',help='restricted observers only; list one-time preparation separately')
    parser.add_argument('--route',choices=('private','public','nic-free'))
    parser.add_argument('--site',choices=SITES,help='reviewed origin profile, not a URL')
    args=parser.parse_intermixed_args()
    try: result=plan(args.profile,args.ids,route=args.route,reads=args.reads,site=args.site)
    except (KeyError,ValueError) as exc: parser.error(str(exc))
    if args.manifest:
        result['runnerInputs']=dict(sorted(runner_manifest().items()))
        if digest(result['runnerInputs'])!=result['runnerSha256']:parser.error('runner inputs changed')
    print(json.dumps(result,indent=2))

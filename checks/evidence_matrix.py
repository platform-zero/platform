"""Read-only capability inventory. No discovery of past runs, test dispatch or release credit."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT / p) for p in ('qualification/journey_core', 'workplace/tests')]
from plan import PROFILES, plan, diagnostic
from providers import graph, FRAGMENTS
from workplace_plan import manifest

# Authorization assertions, not inferred from a driver's name or write effects.
DENIALS = set('''nonoperator-denied visitor-404 password-403 room-denied web-denial restricted-writer-denied
foreign-denied private-repository-denied viewer-denied admin-denied web-visitor-404 spawn-403
same-name-isolation outsider-403 nonrecipient-404 revoked-no-editor outsider-denied nonoperator-403
pending-write-403 uncached-revocation excluded-search excluded-read sfu-denied revoked private-exclusions
cross-schema-denial token-denial isolation cross-database-denial acl-denial visitor-detail-404
visitor-edit-404 unauthorized-denied nonmember new-login-denied other-user same-owner-other-lane'''.split())
RECOVERY = {'restored-records', 'checkpoint-recovery', 'recovery-unseal-binding', 'restored-index',
            'recovered-device-keys', 'restored-bytes', 'isolated-repository'}


# Narrow return probes, not product-wide restore guarantees.
RETURN_PROBES = {
    'donetick': 'completion.py: acknowledged task, attribution, due times and unique history',
    'grafana': 'dashboard UID and spec in resource',
    'homeassistant': 'Hall and Porch Recorder state IDs',
    'jupyterhub': 'non-admin worker identity',
    'jupyter-notebook': 'saved notebook output',
    'keycloak': 'subjects, enabled flags and direct roles',
    'searxng': 'search-readers group bindings only',
    'planka': 'lane accounts without board memberships only',
    'workplace': 'lane identity, running state and retained home',
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


def pinned(path, digest):
    require(path.is_file() and not path.is_symlink(), 'expected a regular local report')
    with path.open('rb') as stream:
        raw = stream.read(8 * 1024**2 + 1)
    require(len(raw) <= 8 * 1024**2 and hashlib.sha256(raw).hexdigest() == digest, 'report size or pin mismatch')
    return json.loads(raw, object_pairs_hook=unique)


def inventory_controls(index):
    return {(s['path'], s['lane'], tuple(s['cases'])): 'not-supplied' for s in index['suites']
            if s['lane'] in ('offline', 'extended')}


def check_results(index, report):
    """Match only reviewed controls, including suite partitions. Never promote to app credit."""
    require(report.get('target') not in (None, 'list', 'doctor', 'inventory') and
            report.get('status') in ('ok', 'incomplete') and
            all(report[k] == index[k] for k in ('schema', 'revision', 'registrySha256', 'dirty')),
            'not an execution report for this checkout and registry')
    def key(row):
        return row['path'], row['lane'], tuple(row['cases'])
    known = {key(s): s for s in index['suites'] if s['lane'] in ('offline', 'extended')}
    target = report['target']
    wanted = {k for k, s in known.items() if target in ('all-offline', s['area']) or
              (target == 'runtime' and s['runtime']) or (target == 'offline' and s['lane'] == 'offline')}
    seen = {}
    for row in report['suites']:
        k = key(row)
        require(k in known and k not in seen and row['engine'] == known[k]['engine'] and
                row['expected'] == len(row['cases']), 'duplicate or foreign suite')
        status = row['status']
        require(status in ('passed', 'failed', 'error', 'skipped', 'blocked', 'mismatch'), 'unknown result')
        if status == 'passed':
            require(type(row['exit']) is int and row['exit'] == 0 and
                    sorted(row['observed']) == sorted(row['cases']) and
                    not any(field in row for field in ('blocked', 'error', 'missing')) and
                    not row.get('skipped') and not row.get('failures'), 'inconsistent suite pass')
        seen[k] = status
    require(seen and seen.keys() == wanted and report['summary']['suites'] == dict(Counter(seen.values()))
            and (report['status'] == 'ok') == (set(seen.values()) == {'passed'}), 'incomplete target')
    return {k: seen.get(k, 'not-selected') for k in known}


def case_results(doc, image, site):
    """One operator-selected final private diagnostic, never progress or pooled results."""
    require(set(doc) <= {'tier', 'authMode', 'imageSha256', 'siteId', 'lifecycle', 'cases', 'selection',
                         'profile', 'siteProfile', 'runnerSha256', 'planSha256', 'behaviors'}, 'unexpected scope')
    require(doc['tier'] == 'targeted-diagnostic-only' and doc['authMode'] == 'sso' and
            doc['profile'] == 'integrated-sso' and doc['siteProfile'] == 'disposable' and
            doc['lifecycle'] == 'clean' and doc['siteId'] == site and str(uuid.UUID(site)) == site and
            uuid.UUID(site).version == 4 and doc['imageSha256'] == image and len(image) == 64 and
            all(c in '0123456789abcdef' for c in image), 'wrong diagnostic scope, site, image or lifecycle')
    ids = doc['behaviors']
    require(isinstance(ids, list) and ids and all(type(i) is str for i in ids), 'invalid behavior selection')
    if 'selection' in doc:
        require(doc['selection'] == 'all-cases', 'invalid diagnostic selection')
        expected = plan('integrated-sso')
    else:
        expected = diagnostic('integrated-sso', ids)
    rows = expected['selected']
    require(all(doc[k] == expected[k] for k in ('planSha256', 'runnerSha256')) and
            ids == [r['id'] for r in rows] and len(doc['cases']) == len(rows), 'stale or incomplete diagnostic')
    outcomes = {}
    for spec, row in zip(rows, doc['cases'], strict=True):
        require((row['journey'], row['client']) == (spec['service'], spec['client']) and
                row['status'] in ('observed', 'failed', 'blocked'), 'unexpected case or outcome')
        if row['status'] == 'observed':
            require(set(row) <= {'journey', 'client', 'status', 'screenshot'}, 'contradictory case outcome')
        outcomes[spec['id']] = row['status']
    return outcomes


def pair_results(doc, image):
    sys.path.insert(0, str(ROOT / 'image/domain'))
    try:
        from release_receipt import check_pair
    finally:
        sys.path.pop(0)
    domain = doc['tier'] == 'datamancy-sso-same-link'
    check_pair(doc, image, public_domain=domain)
    profile = 'integrated-domain' if domain else 'integrated-sso'
    rows = plan(profile)['selected']
    require([(r['service'], r['client']) for r in rows] ==
            [(r['journey'], r['client']) for r in doc['sites'][0]['cases']], 'pair plan mismatch')
    return profile, {r['id']: 'observed' for r in rows}


def matrix(index, controls, outcomes, observed_profile='integrated-sso'):
    review = json.loads((HERE / 'guarantees.json').read_bytes(), object_pairs_hook=unique)
    refs = json.loads((ROOT / 'release/p0-canonical-full.json').read_bytes())['fragments']
    selected = {ref.split('/')[1]: ref for ref in refs}
    require(len(selected) == len(refs) and set(review) == set(selected) | {'workplace'} and graph()[0].keys() == selected.keys(),
            'review lifecycle questions for changed product selection')
    products = {}
    for name, (path, *questions) in review.items():
        refs_for_control = [dict(lane=lane, status=status, cases=list(ids))
                            for (source, lane, ids), status in controls.items() if source == path]
        require((path is None or refs_for_control) and questions and len(set(questions)) == len(questions),
                'invalid review mapping: ' + name)
        ref = selected.get(name)
        products[name] = dict(fragment=ref, fragmentSha256=hashlib.sha256(
            (FRAGMENTS / ref / 'fragment.yaml').read_bytes()).hexdigest() if ref else None,
            compiled='unverified', installed='unverified', control=path, controlResults=refs_for_control,
            cases=[], exclusions=[], lifecycle=[dict(guarantee=q, reboot='unverified', restore='unverified')
                                               for q in questions])
        probe = RETURN_PROBES.get(name)
        products[name]['returnProbe'] = dict(source='qualification/integrity/observe.sh', scope=probe) if probe else None
    plans = {}
    def record(p):
        plans[p['profile']] = {k: p[k] for k in ('runnerSha256', 'planSha256')}
    def add(name, profile, channel, case, checks, source, status='not-supplied', scope=None):
        require(checks and len(set(checks)) == len(checks), 'invalid witness list')
        witnesses = []
        for check in checks:
            kind = ('denial' if check in DENIALS else 'restore' if check in RECOVERY else
                    'reboot' if check == 'reboot' else 'behavior')
            witnesses.append(dict(id=check, kind=kind, status='disabled' if status == 'disabled' else 'unverified'))
        products[name]['cases'].append(dict(profile=profile, channel=channel, id=case, status=status,
                                            source=source, scope=scope, witnesses=witnesses))
    for profile in ('integrated-sso', 'small-direct', 'small-sso', 'integrated-domain', 'live-repeat', 'installed-direct'):
        p = plan(profile)
        record(p)
        for row in p['selected']:
            name = row['service']
            status = 'not-supplied'
            if profile == observed_profile and outcomes:
                status = outcomes.get(row['id'], 'not-selected')
            if profile == 'installed-direct':
                require(row['id']=='donetick.read-assignment' and row['status']=='requires-enrollment'
                        and row['effects']==['read'], 'unreviewed installed reader')
                # Admission only; no running adapter or completion credit.
                status = 'disabled'
            if profile == 'live-repeat':
                require(row['status'] == 'disabled', 'reader policy changed')
                status = 'disabled'
            add(name, profile, row['client'], row['id'], row['witnesses'],
                f'qualification/journeys/{name}/journey.json', status,
                {k: row[k] for k in ('entry', 'roles', 'roster', 'route', 'fixture', 'driver', 'driverSha256',
                                     'contractSha256') if k in row})
        if profile not in ('live-repeat','installed-direct'):
            for name, client, reason in p['exclusions']:
                products[name]['exclusions'].append(dict(profile=profile, client=client, reason=reason))
        if profile == 'integrated-sso':
            for name, spec in p['providersNotScored'].items():
                add(name, profile, 'provider', name, spec['checks'], 'qualification/journey_core/providers.json',
                    spec['status'], {k: spec[k] for k in ('installOnly', 'restoreProcess', 'stateVolumes', 'requiredBy', 'attribution')})
    require(plans.keys() == PROFILES.keys(), 'unreviewed journey profile')
    wp = manifest()
    record(wp)
    source = 'workplace/tests/workplace_plan.py'
    for row in wp['selected']:
        key = row['id'].split('.')[0]
        name = {'matrix': 'element', 'stalwart': 'mailserver'}.get(key, key)
        add(name, wp['profile'], 'workplace', row['id'], row['requires'], source,
            scope={'diagnostics': row['diagnostics'], 'control': wp['scopedControls'][key]})
    for key, checks in wp['sharedChecks'].items():
        add('workplace', wp['profile'], 'shared', key, checks, source)
    cases = [c for product in products.values() for c in product['cases']]
    require(all(p['cases'] for p in products.values()) and
            len({(c['profile'], c['channel'], c['id']) for c in cases}) == len(cases) and
            outcomes.keys() <= {c['id'] for c in cases if c['profile'] == observed_profile},
            'unmapped or duplicate case')
    return dict(schema=1, releaseCredit=False, products=products, plans=plans,
                matrixSha256=hashlib.sha256(Path(__file__).read_bytes() + (HERE / 'guarantees.json').read_bytes()).hexdigest(),
                checkout={k: index[k] for k in ('revision', 'dirty', 'registrySha256')},
                summary=dict(products=len(selected), cases=len(cases), witnesses=sum(len(c['witnesses']) for c in cases),
                             byProfile=Counter(c['profile'] for c in cases),
                             caseOutcomes=Counter(c['status'] for c in cases)))


def ocr(report):
    print('# Current evidence review — questions, not findings')
    print('Require separate reboot and isolated restore records pinned to the original object, actor, image, site and attempt.')
    for name, product in report['products'].items():
        print('\n##', name)
        for c in product['cases']:
            if c['status'] == 'disabled':
                continue
            print(f"- {c['profile']} / {c['channel']} / {c['id']} ({c['status']}): "
                  'Which independent observations establish ' + ', '.join(w['id'] for w in c['witnesses']) + '?')
        if product['returnProbe']:
            print('- Compare with qualification/integrity/observe.sh:', product['returnProbe']['scope'])
        print('- Without recreating state, what survives each return? ' +
              '; '.join(r['guarantee'] for r in product['lifecycle']) + '.')


def render(report, focus):
    print('Subject                         Cases  Observed  Denials  Compiled  Installed  Reboot  Restore  Related checks')
    for name, p in report['products'].items():
        if focus and focus != name:
            continue
        cases = p['cases']
        denied = sum(w['kind'] == 'denial' for c in cases for w in c['witnesses'])
        results = ','.join(r['status'] for r in p['controlResults']) or 'unmapped'
        observed = sum(c['status'] == 'observed' for c in cases)
        print(f'{name:32}{len(cases):5} {observed:9} {denied:8}         ?          ?       ?        ?  {results}')
        if not focus:
            for c in cases:
                if c['status'] in ('failed', 'blocked'):
                    print(f"  {c['id']} ({c['channel']}): {c['status']}")
        if focus:
            for c in cases:
                print(f"  {c['profile']} / {c['channel']} / {c['id']}: {c['status']}")
                print('    ' + ', '.join(w['id'] for w in c['witnesses']))
            for e in p['exclusions']:
                print(f"  {e['profile']} / {e['client']}: N/A ({e['reason']})")
            if p['returnProbe']:
                print('  Return probe (not a result):', p['returnProbe']['scope'])
            for r in p['lifecycle']:
                print('  ? reboot / restore: ' + r['guarantee'])
            if p['control']:
                print('  Related control:', p['control'])
    print('Cases and denials are planned counts. Observed = supplied case summaries only. ? = unverified.')
    print('Related checks do not demonstrate application behavior. No release credit.')


def main():
    parser = argparse.ArgumentParser(prog='./check matrix', description=__doc__)
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--json', action='store_true')
    output.add_argument('--ocr', action='store_true', help='Markdown review questions for evidence gaps')
    from state_inventory import PROFILES as state_profiles, attach, render as render_state
    parser.add_argument('--state', choices=state_profiles, help='include pre-OCI persistence inventory (offline Gradle)')
    parser.add_argument('--product', help='show one product or workplace in detail')
    parser.add_argument('--checks', type=Path, help='current ./check execution JSON')
    parser.add_argument('--checks-sha256')
    parser.add_argument('--diagnostic', type=Path, help='single final private integrated-sso diagnostic.json')
    parser.add_argument('--diagnostic-sha256')
    parser.add_argument('--series', '--pair', dest='pair', type=Path, help='complete, clean ten-site qualification result.json')
    parser.add_argument('--series-sha256', '--pair-sha256', dest='pair_sha256')
    parser.add_argument('--image-sha256')
    parser.add_argument('--site-id')
    args = parser.parse_args()
    if args.ocr and args.state:
        parser.error('--state requires text or JSON output')
    try:
        paired = args.pair is not None or args.pair_sha256 is not None
        if paired:
            require(args.diagnostic is args.diagnostic_sha256 is args.site_id is None, 'cannot pool sites')
        selection = ((args.pair, args.pair_sha256, args.image_sha256) if paired else
                     (args.diagnostic, args.diagnostic_sha256, args.image_sha256, args.site_id))
        for group in ((args.checks, args.checks_sha256), selection):
            require(all(x is None for x in group) or all(group), 'incomplete report selection; see ./check matrix -h')
        # Isolate the checks catalog from the full_stack module of the same name.
        index = json.loads(subprocess.check_output([sys.executable, '-IB', ROOT / 'check', 'list', '--json'],
                                                   cwd=ROOT, timeout=60))
        controls = (check_results(index, pinned(args.checks, args.checks_sha256)) if args.checks
                    else inventory_controls(index))
        outcomes = case_results(pinned(args.diagnostic, args.diagnostic_sha256), args.image_sha256,
                                args.site_id) if args.diagnostic else {}
        profile = 'integrated-sso'
        sites = []
        if paired:
            receipt = pinned(args.pair, args.pair_sha256)
            profile, outcomes = pair_results(receipt, args.image_sha256)
            sites = [site['siteId'] for site in receipt['sites']]
        report = matrix(index, controls, outcomes, profile)
        report['inputs'] = dict(checks=args.checks_sha256, diagnostic=args.diagnostic_sha256,
                                image=args.image_sha256, site=args.site_id, pair=args.pair_sha256, pairSites=sites)
        if args.state:
            attach(report, args.state)
        if args.product is not None:
            require(args.product in report['products'], 'unknown subject')
            report['products'] = {args.product: report['products'][args.product]}
            report['allProductsSummary'] = report.pop('summary')
        if args.ocr:
            ocr(report)
        elif args.json:
            print(json.dumps(report, indent=2))
        else:
            render(report, args.product)
            if args.state:
                render_state(report['persistence'], args.product)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, subprocess.SubprocessError):
        parser.error('invalid or incompatible report, selection, registry or plan; see docs/evidence-matrix.md')
    return 0

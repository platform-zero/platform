#!/usr/bin/env python3
"""Join a VM selection and the existing Acceptance manifest by product ID. No runner is executed.

A direct match is not a ported runner or a passing case. In particular this does
not promote a legacy alias, an Android client pin, or a passing native unit into
application evidence. No VM credentials, site paths, or old media are needed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

SUITE = Path(__file__).resolve().parents[1]
SELECTION = SUITE.parent / 'release/p0-canonical-full.json'
MANIFEST = SUITE / 'cases/manifest.json'
REF = re.compile(r'v[23]/([a-z][a-z0-9-]{0,39})/r[1-9][0-9]*')


def report(selection, manifest, suite):
    originals = [p.read_bytes() for p in (selection, manifest)]
    sel, cases = map(json.loads, originals)
    if sel['schemaVersion'] != 1 or cases['schemaVersion'] != 2 or sel.get('referenceModules'):
        raise ValueError('unsupported selection or case manifest')
    products = {}
    for ref in sel['fragments']:
        match = REF.fullmatch(ref)
        if not match or match[1] in products:
            raise ValueError('expected one canonical fragment per product')
        products[match[1]] = {'ref': ref, 'cases': []}
    targets = [row['serviceId'] for row in cases['targets']]
    if len(set(targets)) != len(targets):
        raise ValueError('duplicate manifest target')
    scoped = cases.get('applianceCases', [])
    if any((r['journey'], r['surface'], r['variant']) != ('workflow','WEB','BROWSER') or
           not re.fullmatch(r'[a-z][a-z0-9-]{0,39}',r['serviceId']) for r in scoped):
        raise ValueError('unsupported appliance-only case')
    seen = set()
    for lane, row in ([('legacy',r) for r in cases['cases']] + [('appliance',r) for r in scoped]):
        name = row['serviceId']
        key = (name, row['journey'], row['surface'], row['variant'])
        identity = (lane,*key)
        if identity in seen or (lane=='legacy' and name not in targets):
            raise ValueError('duplicate or undeclared case')
        seen.add(identity)
        if name not in products:
            continue
        phases = row['implementedPhases']
        if len(phases) != len(set(phases)) or set(phases) - {'INSTALL', 'RESTORE'}:
            raise ValueError('unexpected implemented phase')
        missing = []
        for path in [row['runner'], row.get('adapter'), *row.get('runnerFiles', [])]:
            if not path:
                missing.append('(undeclared)')
                continue
            if Path(path).is_absolute() or '..' in Path(path).parts or not (suite / path).resolve().is_relative_to(suite.resolve()):
                raise ValueError('runner file outside suite')
            if not (suite / path).is_file():
                missing.append(path)
        products[name]['cases'].append({'key': '--'.join(key), 'lane': lane, 'adapter': row.get('adapter'), 'declaredPhases': phases,
                                       'installAssertions': row['assertions'], 'restoreAssertions': row['restoreAssertions'],
                                       'missingFiles': sorted(set(missing))})
    rows = [row for p in products.values() for row in p['cases']]
    return {'kind': 'declarations-only', 'selectionSha256': hashlib.sha256(originals[0]).hexdigest(),
            'manifestSha256': hashlib.sha256(originals[1]).hexdigest(), 'products': products,
            'selected': len(products), 'matched': sum(bool(p['cases']) for p in products.values()),
            'variants': len(rows), 'bothPhasesWithFiles': sum(not r['missingFiles'] and
                set(r['declaredPhases']) == {'INSTALL', 'RESTORE'} for r in rows),
            'otherManifestTargets': sorted(set(targets) - products.keys())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selection', type=Path, default=SELECTION)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    r = report(args.selection, MANIFEST, SUITE)
    if args.json:
        print(json.dumps(r, indent=2))
        return
    print('Selected entry                 Direct variants   With files and both phases declared')
    for name, product in r['products'].items():
        rows = product['cases']
        count = sum(not v['missingFiles'] and set(v['declaredPhases']) == {'INSTALL','RESTORE'} for v in rows)
        print(f'{name:30} {len(rows):>5} {count:>12}' if rows else f'{name:30}     -   no direct manifest case')
    print(f"{r['matched']}/{r['selected']} entries directly matched; {r['variants']} variants; "
          f"{r['bothPhasesWithFiles']} declare both phases with referenced files. Not execution evidence.")


if __name__ == '__main__':
    main()

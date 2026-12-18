#!/usr/bin/env python3
"""Join reviewed VM fragment revisions to the integrated SSO plan. Never score execution or restore."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

SUITE = Path(__file__).resolve().parents[1]
SELECTION = SUITE.parent / 'release/p0-canonical-full.json'
sys.path.insert(0, str(SUITE/'journey_core'))
from plan import plan
from journey_registry import read


def report(selection):
    raw = selection.read_bytes()
    selected = json.loads(raw)
    if (not isinstance(selected, dict) or selected.keys() - {'schemaVersion', 'fragments', 'imageFileCapabilities'} or
            selected.get('schemaVersion') != 1 or not isinstance(selected.get('fragments'), list)):
        raise ValueError('expected schema 1 canonical fragment selection')
    release = set(read(SELECTION)['fragments'])
    products = {}
    for ref in selected['fragments']:
        if not isinstance(ref, str) or ref not in release or ref.split('/')[1] in products:
            raise ValueError('unknown or duplicate canonical release revision')
        products[ref.split('/')[1]] = {'ref': ref, 'cases': []}
    if not products:
        raise ValueError('empty selection')
    integrated = plan('integrated-sso')
    for case in integrated['selected']:
        if case['service'] in products:
            products[case['service']]['cases'].append({key: case[key] for key in ('id','client','driver','driverSha256')})
    providers = {name: row for name, row in integrated['providersNotScored'].items() if name in products}
    return {'kind': 'declarations-only', 'selectionSha256': hashlib.sha256(raw).hexdigest(),
            'profile': integrated['profile'], 'products': products, 'providersNotScored': providers,
            'selected': len(products), 'matched': sum(bool(p['cases']) for p in products.values()),
            'variants': sum(len(p['cases']) for p in products.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selection', type=Path, default=SELECTION, help='filter the integrated plan by exact canonical revisions')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    result = report(args.selection)
    if args.json:
        print(json.dumps(result, indent=2))
        return
    for name, product in result['products'].items():
        variants = ', '.join(row['id'] for row in product['cases'])
        print(f"{name:30} {variants or 'no client journey'}")
    print(f"{result['matched']}/{result['selected']} products with client journeys; {result['variants']} cases; "
          f"{len(result['providersNotScored'])} separate provider contracts. Not execution or restore evidence.")


if __name__ == '__main__':
    main()

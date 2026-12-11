#!/usr/bin/env python3
"""Resolve reviewed upstream version references to immutable linux/amd64 OCI identities.

The input is an array of {product, reference, source}; fetching is metadata only.
Never copy a tag, run upstream code, or change an existing lock or image.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
PRODUCT = re.compile(r'[a-z0-9][a-z0-9-]*')
REFERENCE = re.compile(r'([a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9._/-]*):([A-Za-z0-9][A-Za-z0-9._-]*)')


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def resolve(record, fetch):
    name = record['product']
    match = REFERENCE.fullmatch(record['reference'])
    if not PRODUCT.fullmatch(name) or not match or not re.search(r'\d', match[2]):
        raise ValueError('expected a product and explicit versioned registry reference')
    repository = match[1]
    tagged = fetch(record['reference'])
    index = json.loads(tagged)
    tag_digest = digest(tagged)
    if 'manifests' in index:
        selected = [m['digest'] for m in index['manifests'] if (m.get('platform', {}).get('os'),
                    m.get('platform', {}).get('architecture')) == ('linux', 'amd64')]
        if len(selected) != 1 or not DIGEST.fullmatch(selected[0]):
            raise ValueError('expected exactly one linux/amd64 manifest')
        manifest_digest = selected[0]
    else:
        manifest_digest = tag_digest
    pin = f'{repository}@{manifest_digest}'
    raw = fetch(pin)
    if digest(raw) != manifest_digest:
        raise ValueError('registry manifest bytes differ from digest')
    desc = json.loads(raw)['config']
    config = fetch(pin, config=True)
    if digest(config) != desc['digest'] or len(config) != desc['size']:
        raise ValueError('registry config bytes differ from manifest')
    cfg = json.loads(config)
    if (cfg.get('os'), cfg.get('architecture')) != ('linux', 'amd64'):
        raise ValueError('registry config is not linux/amd64')
    return {**record, 'pinnedImage': pin, 'imageId': desc['digest'].split(':')[1],
            'repoDigests': sorted({f'{repository}@{tag_digest}', pin}),
            'selectedManifestDigest': manifest_digest, 'os': 'linux', 'architecture': 'amd64'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('references', type=Path)
    p.add_argument('output', type=Path)
    p.add_argument('--skopeo', default='skopeo')
    p.add_argument('--jobs', type=int, default=4, choices=range(1, 9))
    args = p.parse_args()
    records = json.loads(args.references.read_text())
    if not records or len({r['product'] for r in records}) != len(records):
        p.error('product list must be nonempty and unique')

    def fetch(ref, *, config=False):
        return subprocess.run([args.skopeo, '--override-os', 'linux', '--override-arch', 'amd64',
                               'inspect', '--raw', *(['--config'] if config else []), 'docker://' + ref],
                              check=True, timeout=40, stdout=subprocess.PIPE).stdout

    def candidate(row):
        try:
            result = resolve(row, fetch)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
            print(f'UNRESOLVED {row["product"]}: {exc}', file=sys.stderr, flush=True)
            return row['product'], None
        print(f'PINNED {row["product"]} {row["reference"]} {result["selectedManifestDigest"]}', file=sys.stderr, flush=True)
        return row['product'], result

    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        results = list(executor.map(candidate, records))
    unresolved = [name for name, result in results if result is None]
    out = {'schemaVersion': 1, 'status': 'upstream-candidates-not-qualified',
           'images': [result for _, result in results if result is not None], 'unresolved': unresolved}
    with args.output.open('x') as f:
        json.dump(out, f, indent=2)
        f.write('\n')
    return bool(unresolved)


if __name__ == '__main__':
    raise SystemExit(main())

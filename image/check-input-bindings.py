#!/usr/bin/env python3
"""Build-time consistency checks for a compiled bundle; not release admission."""
import csv
from collections import Counter, defaultdict
from pathlib import Path
import sys

def require(condition, context):
    if not condition:
        raise ValueError(f'inconsistent guest input bindings: {context}')


bundle = Path(sys.argv[1])
usage = defaultdict(set)
sources = {}
assets = defaultdict(set)
for file, owner, purpose, consumers, source in csv.reader((bundle/'inputs.tsv').read_text().splitlines(), delimiter='\t'):
    require(file not in sources and source in ('release', 'fresh-env', 'site-pki', 'site-render', 'site'), file)
    sources[file] = source
    usage[file] = set(consumers.split(','))
    if source == 'release':
        assets['release-inputs'].add(file)
    if source in ('fresh-env','site-render'):
        assets['site-templates'].add(file)
pki_rows = list(csv.reader((bundle/'site-pki.tsv').read_text().splitlines(), delimiter='\t'))
require(sorted(row[1] for row in pki_rows if row[0] == 'output') == sorted(f for f, src in sources.items() if src == 'site-pki'), 'site-pki')
render = list(csv.reader((bundle/'site-render.tsv').read_text().splitlines(), delimiter='\t'))
require(sorted(row[0] for row in render) == sorted(f for f, src in sources.items() if src == 'site-render'), 'site-render')
for sub in ('release-inputs', 'site-templates'):
    directory = bundle/sub
    require(not directory.is_symlink() and {p.name for p in directory.iterdir()} == assets[sub]
            and all(p.is_file() and not p.is_symlink() for p in directory.iterdir()), sub)
for unit in (bundle/'units').glob('*.container'):
    proc = unit.stem.removeprefix('p0v3-vm-')
    seen = set()
    for line in unit.read_text().splitlines():
        if not line.startswith(('Volume=', 'EnvironmentFile=')):
            continue
        path = Path(line.partition('=')[2].partition(':')[0])
        if path.parent not in (Path('/usr/share/p0/release-inputs'), Path('/var/lib/p0/inputs')):
            continue
        file = path.name
        require(file in sources and (sources[file] == 'release') == (path.parent.name == 'release-inputs'), (proc, file))
        seen.add(file)
    require(seen == {f for f, processes in usage.items() if proc in processes}, proc)
print('PASS: compiled source, payload names and consumer mounts/env agree:', dict(Counter(sources.values())))

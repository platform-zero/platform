#!/usr/bin/env python3
"""Inspect only compiled guest Quadlet declarations, never the site or container engine."""
import argparse
from pathlib import Path
import re
import stat
import sys

PREFIX = 'p0v3-vm-net-'
PORTS = {'mas': 8080, 'synapse': 8008}


def unit_text(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 32 * 1024:
        raise ValueError(f'not a bounded unit file: {path.name}')
    return path.read_text(encoding='utf8')


def fields(text, section):
    """Repeated keys matter; RuntimeQuadlets.renderGuest emits single-line assignments."""
    current = None
    for line in text.splitlines():
        if line.startswith('['):
            current = line
        elif current == section and '=' in line and not line.startswith('#'):
            yield tuple(line.split('=', 1))


def attachments(text, peer):
    entries = list(fields(text, '[Container]'))
    if [v for k, v in entries if k == 'ContainerName'] != ['p0v3-vm-' + peer]:
        raise ValueError(f'unexpected container: {peer}')
    global_names = {v for k, v in entries if k == 'NetworkAlias'}
    result = {}
    for key, value in entries:
        if key != 'Network':
            continue
        match = re.fullmatch(PREFIX + r'([a-z0-9-]+)\.network(?::(alias=[a-z0-9.-]+(?:,alias=[a-z0-9.-]+)*))?', value)
        if not match or match[1] in result or (global_names and match[2]):
            raise ValueError(f'unsupported attachment on {peer}')
        scoped = {a.removeprefix('alias=') for a in match[2].split(',')} if match[2] else set()
        result[match[1]] = global_names | scoped
    if not result:
        raise ValueError(f'no declared networks on {peer}')
    return result


def named_edges(source, target, hostname):
    return sorted(net for net in source.keys() & target.keys() if hostname in target[net])


def inspect(units):
    if units.absolute() != units.resolve(strict=True):
        raise ValueError('supply the real compiled units directory')
    peers = {p: attachments(unit_text(units / f'p0v3-vm-{p}.container'), p)
             for p in (*PORTS, 'caddy')}
    # Read network units only for the two endpoints, not Caddy's unrelated routes.
    for net in peers['mas'].keys() | peers['synapse'].keys():
        name = PREFIX + net
        actual = list(fields(unit_text(units / (name + '.network')), '[Network]'))
        if sorted(actual) != sorted([('NetworkName', name), ('Internal', 'true')]):
            raise ValueError(f'unrecognized guest network definition: {net}')
    for p in PORTS:
        print(f'{p}: networks={",".join(sorted(peers[p]))}')
    both = True
    for caller, target in [('mas', 'synapse'), ('synapse', 'mas')]:
        edges = named_edges(peers[caller], peers[target], target)
        print(f'{caller} -> http://{target}:{PORTS[target]}: ' + (', '.join(edges) or 'NO declared named edge'))
        both = both and bool(edges)
    for p in PORTS:
        web = p + '-web'
        present = web in named_edges(peers['caddy'], peers[p], p)
        print(f'Caddy -> {p} on {web} (separate ingress edge): {present}')
    return both


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('units', type=Path, help='compiled bundle/units directory only')
    args = parser.parse_args()
    try:
        sys.exit(0 if inspect(args.units) else 1)
    except (OSError, ValueError) as exc:
        parser.exit(2, f'incomplete metadata: {exc}\n')

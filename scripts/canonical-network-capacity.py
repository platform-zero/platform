#!/usr/bin/env python3
"""Read-only IPv4 capacity report for the fixed canonical-v2 store. Never runs Podman."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

STORE = Path('/mnt/media/p0-v3/runtime-stores/canonical-v2')
MODULE_SHA256 = '3df1d14b3612530ac0f45c670e4a41b223c505f16002d19ba4ccfaefb9fba920'
V4 = ipaddress.IPv4Network
ORIGINAL = (V4('10.203.0.0/16'), 24)
DEFAULT = V4('10.204.0.0/24')
PRIVATE = tuple(map(V4, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
HEADROOM = 8
MAX_SLOTS = 65536
LEAF = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.json\Z')


class ReportError(ValueError):
    """A bounded diagnostic authored here, without raw input or object names."""


def require(condition, diagnostic):
    if not condition:
        raise ReportError(diagnostic)


def strict_json(raw):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            require(k not in obj, 'duplicate JSON key')
            obj[k] = v
        return obj
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid JSON number')))


def parse_policy(value):
    require(isinstance(value, dict) and set(value) == {'schemaVersion', 'pools'} and
            type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and
            type(value['pools']) is list and 1 <= len(value['pools']) <= 16, 'invalid network-pools.json schema')
    pools = [ORIGINAL]
    for item in value['pools']:
        require(isinstance(item, dict) and set(item) == {'base', 'size'} and
                type(item['base']) is str and type(item['size']) is int, 'invalid pool entry')
        base, size = V4(item['base']), item['size']
        require(str(base) == item['base'] and any(base.subnet_of(n) for n in PRIVATE) and
                24 <= size <= 28 and base.prefixlen <= size, 'pool must be aligned RFC1918 space with /24 through /28 slots')
        require(not base.overlaps(DEFAULT) and not any(base.overlaps(n) for n, _ in pools), 'overlapping pool or default bridge')
        pools.append((base, size))
    require(sum(1 << (size - n.prefixlen) for n, size in pools) <= MAX_SLOTS, 'too many slots in policy')
    return pools


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_ctime_ns, s.st_mtime_ns)


def guarded_read(path, owner, maximum, mode=None):
    # Don't block on an unexpected FIFO and don't follow a symlink on the final open.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == owner and s.st_nlink == 1 and
                not s.st_mode & 0o022 and (mode is None or stat.S_IMODE(s.st_mode) == mode) and
                0 < s.st_size <= maximum, 'untrusted or oversized input file')
        raw = f.read(maximum + 1)
        require(len(raw) == s.st_size and identity(s) == identity(os.fstat(f.fileno())) == identity(path.lstat()),
                'input file changed during observation')
    return raw


def guarded_dir(path, owner):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == owner and not s.st_mode & 0o022 and
            path.resolve(strict=True) == path, 'untrusted canonical configuration directory')
    return identity(s)


def snapshot(store, owner=0):
    directory = store / 'networks'
    dirs = (store.parent, store, directory)
    before = tuple(guarded_dir(p, owner) for p in dirs)
    module = guarded_read(store / 'containers.conf', owner, 4096, 0o644)
    require(hashlib.sha256(module).hexdigest() == MODULE_SHA256 and
            guarded_read(store / 'ready', owner, 65, 0o644) == (MODULE_SHA256 + '\n').encode(),
            'unexpected canonical module or ready pin; no capacity assertion')
    try:
        policy = guarded_read(store / 'network-pools.json', owner, 65536, 0o644)
    except FileNotFoundError:
        policy = None
    pools = [ORIGINAL] if policy is None else parse_policy(strict_json(policy))
    roster = {}
    blocks = set()
    ids = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.name.endswith('.json'):
                continue
            require(LEAF.fullmatch(entry.name) and len(roster) < 65536, 'unexpected canonical network file or roster size')
            raw = guarded_read(directory / entry.name, owner, 262144)
            row = strict_json(raw)
            require(isinstance(row, dict) and row.get('name') == entry.name[:-5] and
                    isinstance(row.get('id'), str) and re.fullmatch('[0-9a-f]{64}', row['id']) and
                    row['id'] not in ids, 'invalid canonical network identity')
            ids.add(row['id'])
            subnets = row.get('subnets')
            require(isinstance(subnets, list) and 1 <= len(subnets) <= 64, 'canonical network has unknown address allocation')
            for subnet in subnets:
                require(isinstance(subnet, dict) and isinstance(subnet.get('subnet'), str), 'invalid canonical subnet')
                net = ipaddress.ip_network(subnet['subnet'])
                if net.version == 4:
                    blocks.add(net)
            roster[entry.name] = hashlib.sha256(raw).digest()
    require(before == tuple(guarded_dir(p, owner) for p in dirs), 'canonical directories changed during observation')
    return pools, blocks, roster, policy


def host_prefixes(routes, links, rules):
    result = set()
    def add(value):
        require(isinstance(value, str), 'invalid host prefix')
        if value not in ('all', 'default'):
            net = V4(value, strict=False)
            if net.prefixlen:
                result.add(net)
    for records in (routes, links, rules):
        require(isinstance(records, list) and len(records) <= 65536, 'unusable host IP inventory')
    for route in routes:
        require(isinstance(route, dict) and 'dst' in route, 'route lacks destination')
        add(route['dst'])
    for link in links:
        require(isinstance(link, dict) and isinstance(link.get('addr_info'), list), 'link lacks address inventory')
        for addr in link['addr_info']:
            require(isinstance(addr, dict) and addr.get('family') == 'inet' and type(addr.get('prefixlen')) is int and
                    isinstance(addr.get('local'), str), 'unusable IPv4 interface address')
            add(f"{addr['local']}/{addr['prefixlen']}")
            if 'peer' in addr:
                add(addr['peer'])
    for rule in rules:
        require(isinstance(rule, dict), 'invalid route rule')
        for field in ('src', 'dst', 'from', 'to'):
            if field in rule:
                add(rule[field])
    return result


def host_snapshot():
    def get(*args):
        p = subprocess.run(['/usr/bin/ip', '-4', '-j', *args], env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'},
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True)
        require(0 < len(p.stdout) <= 16 * 1024 * 1024, 'unusable ip output')
        return strict_json(p.stdout)
    return host_prefixes(get('route', 'show', 'table', 'all'), get('addr', 'show'), get('rule', 'show'))


def count_blocked(base, size, occupied):
    # Work in slot indices, not individual IP addresses. A /32 consumes one slot; a
    # /16 can consume every slot. Merge nested/adjacent conflicts instead of double-counting.
    origin, last = int(base.network_address), int(base.broadcast_address)
    shift = 32 - size
    intervals = sorted(((max(origin, int(n.network_address)) - origin) >> shift,
                        (min(last, int(n.broadcast_address)) - origin) >> shift)
                       for n in occupied if n.overlaps(base))
    prev, count = -1, 0
    for lo, hi in intervals:
        count += max(0, hi - max(lo - 1, prev))
        prev = max(prev, hi)
    return count


def report(pools, configured, host, needed):
    require(type(needed) is int and 0 <= needed <= MAX_SLOTS, 'invalid batch demand')
    rows = []
    for base, size in pools:
        slots = 1 << (size - base.prefixlen)
        used = count_blocked(base, size, configured)
        conflict = count_blocked(base, size, configured | host) - used
        rows.append(dict(base=str(base), size=size, slots=slots, configuredSlots=used,
                         extraHostConflictSlots=conflict, freeSlots=slots-used-conflict))
    free = sum(p['freeSlots'] for p in rows)
    return dict(status='ENOUGH_SLOTS' if free >= needed + HEADROOM else 'SHORTAGE', neededNetworks=needed,
                reserveSlots=HEADROOM, observedFreeSlots=free, shortfall=max(0, needed+HEADROOM-free), pools=rows)


def run(needed, proposed, store=STORE, get_host=host_snapshot, owner=0):
    first = snapshot(store, owner)
    host = get_host()
    require(host == get_host() and first == snapshot(store, owner), 'drift between observations; repeat report, not create')
    pools, configured, roster, policy = first
    current = report(pools, configured, host, needed)
    out = dict(scope='canonical config plus IPv4 routes/addresses/rules in observer namespace; not other stores or site IPAM',
               admission=False, definitions=len(roster), current=current)
    if proposed:
        additions = []
        for raw in proposed:
            base, size = raw.rsplit(':', 1)
            require(re.fullmatch(r'2[4-8]', size), 'use BASE:SIZE for supplemental pool')
            additions.append({'base': base, 'size': int(size)})
        proposal = {'schemaVersion': 1, 'pools': ([] if policy is None else strict_json(policy)['pools']) + additions}
        expanded = parse_policy(proposal)
        for base, _ in expanded[len(pools):]:
            require(not any(base.overlaps(n) for n in configured | host), 'proposed pool overlaps observed local state')
        out.update(proposal=proposal, projected=report(expanded, configured, host, needed),
                   note='Proposal only; requires independent address authority, writer exclusion and an installed consuming controller.')
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--needed', type=int, required=True, help='number of *new* networks in the complete batch')
    parser.add_argument('--propose', metavar='CIDR:SIZE', action='append', default=[],
                        help='evaluate a supplemental pool without installing it (repeatable)')
    a = parser.parse_args()
    try:
        data = run(a.needed, a.propose)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        # Omit potentially foreign JSON values from logs; report the class and allowlisted internal diagnostics only.
        print(json.dumps({'status':'UNKNOWN', 'admission':False, 'error':
                          str(exc) if isinstance(exc, ReportError) else type(exc).__name__}))
        return 2
    print(json.dumps(data, indent=2))
    # Proposals do NOT change current capacity/reported exit status.
    return 0 if data['current']['status'] == 'ENOUGH_SLOTS' else 1


if __name__ == '__main__':
    sys.exit(main())

"""Build-only owner of VM Quadlet and systemd drop-ins. No site values or execution."""
import argparse
import json
import os
from pathlib import Path
import re

QUAD = Path('etc/containers/systemd')
SYSTEM = Path('etc/systemd/system')
PREFIX = 'p0v3-vm-'


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing or linked VM input: ' + str(path))
    return path.read_bytes()


def helper_bindings(bundle, root):
    """Select additions from release intent and base capabilities, never stray executables."""
    units = bundle/'units'
    selected = set()
    search = bundle/'site-templates/searxng-settings.yml'
    if search.is_file() and b'# P0 search: upstream-web-v2' in regular(search).splitlines():
        selected.add('search-link')
    if ((bundle/'site-ntfy-templates').is_dir() and os.access(root/'usr/bin/python3', os.X_OK)
            and any((root/'usr/lib').glob('python3.*/lib-dynload/_sqlite3*.so'))):
        selected.add('ntfy-original')
    exporter = units/(PREFIX+'node-exporter.container')
    if exporter.is_file() and b'--collector.textfile.directory=/run/p0-metrics' in regular(exporter):
        selected.add('vm-metrics')
    if (units/(PREFIX+'guard-decisions.container')).is_file():
        selected.add('guard-decisions')
    if (units/(PREFIX+'rtc-authorizer.container')).is_file():
        selected.update(('rtc-edge-ca', 'rtc-private-media'))
    auth = bundle/'auth-plan.json'
    if auth.is_file():
        plan = json.loads(regular(auth))
        if plan['journeys'].get('v3/kopia/r1') == 'scoped_operator_sso':
            if plan['mode'] != 'sso' or not (bundle/'tasks/kopia.json').is_file():
                raise ValueError('missing scoped Kopia binding')
            selected.add('kopia-verify')
    return selected


def layout(bundle, root):
    """Join the final (possibly domain-projected) units and installed helper bindings."""
    tables = ['services.list', 'volumes.tsv', 'images.tsv', 'initializers.tsv', 'inputs.tsv',
              'site-pki.tsv', 'site-render.tsv', 'site-policy.list']
    for optional in ('auth-plan.json', 'domain.json', 'domain-edge.json'):
        if (bundle/optional).exists():
            tables.append(optional)
    for table in tables:
        if regular(bundle/table) != regular(root/'usr/share/p0'/table):
            raise ValueError('changed installed inventory: '+table)
    services = regular(bundle/'services.list').decode('ascii').splitlines()
    if len(set(services)) != len(services) or not all(
            re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*\.service', s) for s in services):
        raise ValueError('invalid service inventory')
    containers = {s.removesuffix('.service') + '.container' for s in services}
    networks = {p.name for p in (bundle/'units').glob('*.network')}
    if any(not re.fullmatch(r'p0v3-vm-net-[a-z][a-z0-9-]{0,39}\.network', n) for n in networks):
        raise ValueError('invalid guest network')
    units = root/QUAD
    for name in containers | networks:
        if regular(units/name) != regular(bundle/'units'/name):
            raise ValueError('changed installed unit: ' + name)
    if (bundle/'domain.json').is_file():
        # domain/install.py separately verifies publication authority and edge policy.
        edge = 'p0-domain-edge.container'
        if regular(units/edge) != regular(Path(__file__).parent/'domain'/edge):
            raise ValueError('changed domain edge')
        containers.add(edge)
    actual = {p.name for p in units.iterdir() if p.name.endswith(('.container', '.network'))}
    if actual != containers | networks:
        raise ValueError('unexpected installed unit set')
    drops = {}

    def add(unit, name, *lines):
        parent = QUAD if unit.endswith('.container') else SYSTEM
        if ((parent == QUAD and unit not in containers) or
                (parent == SYSTEM and unit not in service_targets)):
            raise ValueError('missing drop-in target: ' + unit)
        path = parent/(unit+'.d')/(name+'.conf')
        if path in drops:
            raise ValueError('duplicate VM drop-in: ' + name)
        drops[path] = ('\n'.join(lines)+'\n').encode()

    # Network creation uses the same prepared store as the containers.
    network_services = [n.removesuffix('.network')+'-network.service' for n in sorted(networks)]
    service_targets = set(services + network_services + ['p0-appliance.service'])
    add('p0-appliance.service', '10-bundle', '[Unit]',
        *(line for s in services for line in ('Requires='+s, 'After='+s)))
    for service in services + network_services:
        add(service, '10-site', '[Unit]', 'Requires=p0-site-prepare.service', 'After=p0-site-prepare.service')

    # Only the one-time ERP site installer needs the cold bootstrap budget.
    # Do not extend the ordinary Quadlet readiness timeout for other services.
    installer = PREFIX+'erp-native-site-install.service'
    if installer in services:
        add(installer, '20-commission', '[Service]', 'TimeoutStartSec=65min')

    helpers = helper_bindings(bundle, root)
    for name in helpers:
        target = root/'usr/libexec/p0'/name
        if target.is_symlink() or not target.is_file() or not os.access(target, os.X_OK):
            raise ValueError('missing installed helper: '+name)
    if 'search-link' in helpers:
        add(PREFIX+'searxng.service', '40-search-link', '[Unit]', 'Wants=p0-search-link.service')
    if 'ntfy-original' in helpers:
        add(PREFIX+'ntfy.service', '20-ntfy-original', '[Service]',
            'ExecStartPre=/usr/libexec/p0/ntfy-original prestart /var/lib/p0')
    if 'guard-decisions' in helpers:
        for target, label, mode, extra in (
                ('guard-decisions', '20-endpoint', 'rw', ['Volume=/usr/libexec/p0/guard-decisions:/usr/libexec/p0/guard-decisions:ro,rprivate']),
                ('caddy', '20-decisions', 'ro', [])):
            add(PREFIX+target+'.container', label, '[Unit]', 'After=systemd-tmpfiles-setup.service',
                '[Container]', *extra, f'Volume=/run/p0-decisions:/run/p0-decisions:{mode},rprivate')
    if 'vm-metrics' in helpers:
        add(PREFIX+'node-exporter.container', '20-vm-metrics', '[Unit]', 'Wants=p0-vm-metrics.timer',
            'After=systemd-tmpfiles-setup.service', '[Container]', 'Volume=/run/p0-metrics:/run/p0-metrics:ro,rprivate')
    if PREFIX+'homeassistant.container' in containers:
        add(PREFIX+'homeassistant.container', '20-recorder', '[Container]',
            'Volume=/run/p0-recorder-boot:/run/secrets/recorder-boot:ro,rprivate')
    if 'rtc-edge-ca' in helpers:
        add(PREFIX+'rtc-authorizer.container', '20-private-edge', '[Unit]', 'Requires=p0v3-vm-caddy.service',
            'After=p0v3-vm-caddy.service', '[Container]',
            'Volume=/run/p0-rtc-edge/root.pem:/etc/ssl/certs/ca-certificates.crt:ro',
            '[Service]', 'ExecStartPre=/usr/libexec/p0/rtc-edge-ca')
        add(PREFIX+'livekit.container', '30-private-media', '[Unit]', 'Requires=p0-rtc-media-prepare.service',
            'After=p0-rtc-media-prepare.service', '[Container]', 'EnvironmentFile=/run/p0-rtc-media/sfu.env')
        add('p0-appliance.service', '30-rtc-media', '[Unit]', 'Requires=p0-rtc-media.service', 'After=p0-rtc-media.service')
    if 'kopia-verify' in helpers:
        add(PREFIX+'caddy.container', '20-kopia', '[Unit]', 'Requires=p0-kopia-op.service', 'After=p0-kopia-op.service',
            '[Container]', 'Volume=/run/p0-kopia-op:/run/p0-kopia-op:ro,rprivate')
    return containers, networks, drops, helpers


def review(bundle, root, *, install=False):
    containers, networks, drops, helpers = layout(bundle, root)
    for path, content in drops.items():
        target = root/path
        if target.parent.is_symlink():
            raise ValueError('linked drop-in directory')
        if install:
            target.parent.mkdir(exist_ok=True)
            with target.open('xb') as stream:
                stream.write(content)
        if regular(target) != content:
            raise ValueError('incorrect VM drop-in: ' + str(path))
    for parent in (QUAD, SYSTEM):
        for folder in (root/parent).glob('*.d'):
            if parent == SYSTEM and not folder.name.startswith(('p0-', PREFIX)):
                continue
            if folder.is_symlink() or any(p.relative_to(root) not in drops for p in folder.iterdir()):
                raise ValueError('unplanned VM drop-in: ' + folder.name)
    # Keep actual installed memberships and hard requirements distinct from scheduling.
    volumes = {}
    for row in regular(bundle/'volumes.tsv').decode('ascii').splitlines():
        key, uid, gid = row.split('\t')
        if key in volumes or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', key) or not (uid.isdigit() and gid.isdigit()):
            raise ValueError('invalid or duplicate volume: '+key)
        volumes[key] = dict(uid=int(uid), gid=int(gid), readers=[])
    system_units = {p.name for p in (root/SYSTEM).glob('p0-*') if p.suffix in ('.service', '.timer')}
    if not {'p0-appliance.service', 'p0-site-prepare.service'} <= system_units:
        raise ValueError('missing site service')
    result = {}
    for name in sorted(containers | networks | system_units):
        lines = regular(root/(SYSTEM if name in system_units else QUAD)/name).decode().splitlines()
        if name in containers:
            service = name.removesuffix('.container')+'.service'
        elif name in networks:
            service = name.removesuffix('.network')+'-network.service'
        else:
            service = name
        for path, data in drops.items():
            if path.parent.name in (name+'.d', service+'.d'):
                lines.extend(data.decode().splitlines())
        result[name] = {key: [line.split('=', 1)[1] for line in lines if line.startswith(key+'=')]
                        for key in ('Network', 'Volume', 'EnvironmentFile', 'Requires', 'Wants', 'After', 'Before')}
        for requirement in result[name]['Requires'] + result[name]['Wants']:
            for unit in requirement.split():
                if unit.startswith('p0-') and unit not in system_units:
                    raise ValueError('missing service binding: '+unit)
                if unit.startswith(PREFIX) and unit.removesuffix('.service')+'.container' not in containers:
                    raise ValueError('unknown process dependency: '+unit)
        for mount in result[name]['Volume']:
            source = mount.partition(':')[0]
            if source.startswith('/var/lib/p0/volumes/'):
                key = source.removeprefix('/var/lib/p0/volumes/')
                if key not in volumes:
                    raise ValueError('unbound site volume on '+name)
                volumes[key]['readers'].append(name)
        for binding in result[name]['Network']:
            if binding != 'none' and binding.partition(':')[0] not in networks:
                raise ValueError('unknown network on '+name)
    return dict(stage='assembled-root', runtimeObserved=False, units=result, volumes=volumes, helpers=sorted(helpers),
                dropIns=sorted(map(str, drops)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('root', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--install', action='store_true')
    mode.add_argument('--helpers', action='store_true')
    args = parser.parse_args()
    if args.helpers:
        for helper in sorted(helper_bindings(args.bundle, args.root)):
            print(helper)
        raise SystemExit(0)
    report = review(args.bundle, args.root, install=args.install)
    if not args.install:
        print(json.dumps(report, sort_keys=True))

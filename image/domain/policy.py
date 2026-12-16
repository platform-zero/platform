"""Explicit public deployment profiles. A route in the graph is not publication authority."""
import json
from pathlib import Path

ZONE = 'datamancy.net'
ISSUER = 'https://auth.' + ZONE + '/realms/p0v3'
PRIVATE = frozenset('qbittorrent decisions kopia grafana prometheus'.split())
EDGE = frozenset('''auth keycloak-auth home jellyfin groupware files office notebooks
    api.matrix matrix matrix-auth matrix-rtc chat element social forgejo planka
    websearch wiki donetick erp firefly firefly-importer'''.split())
HOSTS = tuple(sorted(f'{name}.{ZONE}' for name in EDGE))
DIRECT_HOST = 'donetick-native.' + ZONE
DIRECT_UNITS = frozenset('p0v3-vm-'+name+'.container' for name in (
    'caddy', 'donetick', 'donetick-actors-init', 'donetick-db-init', 'postgres-init', 'postgres'))
PROFILES = ('sso', 'direct')


def hosts_for(profile):
    if profile == 'sso':
        return HOSTS
    if profile == 'direct':
        return (DIRECT_HOST,)
    raise ValueError('unrecognized domain profile')


# The internal Caddy presents per-service certificates to back channels and uses
# its own site-local root for the other routes. Never substitute public trust there.
ROOTS = {'auth': 'identity', 'files': 'seafile', 'office': 'onlyoffice-office',
         'firefly': 'finance-ingress', 'groupware': 'sogo'}
CADDY_ID = '5813f7eb9b94fac4970f9f576695fe1ed1d53d41586fd3eaa350caf7c4627d9c'
LINK = 'p0v3-vm-net-domain-link'
NETWORK = f'[Network]\nNetworkName={LINK}\nInternal=true\n'
BINDING = f'Network={LINK}.network:alias=caddy'


def edge_config(profile='sso'):
    """An isolated, second guest Caddy. No application networks, UI logs or ACME credentials."""
    hosts = hosts_for(profile)
    routes = []
    for host in hosts:
        label = host.removesuffix('.' + ZONE)
        root = ROOTS.get(label, 'edge')
        match = {'host': [host]}
        if label == 'auth':
            # No Admin REST, master realm or admin console on the public listener.
            match['path'] = ['/realms/p0v3/*', '/resources/*']
        proxy = {'handler': 'reverse_proxy', 'upstreams': [{'dial': 'caddy:443'}],
                 'headers': {'request': {'set': {'Host': [host]},
                                         'delete': ['Forwarded', 'X-Forwarded-Host', 'X-Forwarded-Proto', 'X-Forwarded-For']}},
                 'transport': {'protocol': 'http', 'tls': {'server_name': host,
                     'ca': {'provider': 'file', 'pem_files': [f'/edge/{root}-ca.pem']}}}}
        routes.append({'match': [match], 'handle': [proxy], 'terminal': True})
    routes.append({'handle': [{'handler': 'static_response', 'status_code': 404}]})
    server = {'listen': [':8443'], 'protocols': ['h1', 'h2'], 'strict_sni_host': True,
              'read_header_timeout': '15s', 'idle_timeout': '2m',
              'automatic_https': {'disable': True}, 'tls_connection_policies': [{'match': {'sni': list(hosts)}}],
              'routes': routes}
    return {'admin': {'listen': '127.0.0.1:2019', 'config': {'persist': False}},
            'logging': {'logs': {'default': {'exclude': ['http.log.access', 'http.log.error']}}},
            'apps': {'http': {'servers': {'public': server}}, 'tls': {'certificates': {'load_files': [
                {'certificate': '/edge/current/fullchain.pem', 'key': '/edge/current/privkey.pem'}]}}}}


def manifest(profile='sso'):
    return {'profile': f'datamancy-{profile}-v1', 'issuer': ISSUER if profile == 'sso' else None,
            'hosts': list(hosts_for(profile)), 'privateOnly': sorted(PRIVATE) if profile == 'sso' else [],
            'caddy': CADDY_ID}


def verify(bundle):
    bundle = Path(bundle)
    units = bundle/'units'
    endpoints = [(path.name, line) for path in units.glob('*.container')
                 for line in path.read_text().splitlines() if LINK in line]
    document = json.loads((bundle/'domain.json').read_text())
    plan = json.loads((bundle/'auth-plan.json').read_text())
    mode = plan['mode']
    if (mode not in PROFILES or (units/(LINK+'.network')).read_text() != NETWORK or
        endpoints != [('p0v3-vm-caddy.container', BINDING)] or document != manifest(mode) or
        json.loads((bundle/'domain-edge.json').read_text()) != edge_config(mode)):
        raise ValueError('wrong public domain profile')
    if mode == 'direct' and (plan.get('routeLabels') != {'donetick-native':'native'} or
                             {p.name for p in units.glob('*.container')} != DIRECT_UNITS or
                             set((bundle/'services.list').read_text().splitlines()) !=
                             {name.removesuffix('.container')+'.service' for name in DIRECT_UNITS}):
        raise ValueError('direct domain bundle is not the native DoneTick closure')
    return mode

#!/usr/bin/python3
"""Shared exact-host private A09 adapter custody and restricted original-host bridge.

Imported by native/browser/official Android business adapters, never a generic success
backend. Effectful clients must still perform their own original-ID readback and denial.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import hashlib
import http.client
from http.cookies import SimpleCookie
import ipaddress
from pathlib import Path
import re
import socket
import ssl
from provider_native import decode, private, require, save

HOSTS = frozenset({'forgejo.datamancy.net', 'bookstack.datamancy.net', 'firefly.datamancy.net',
                   'firefly-importer.datamancy.net', 'erp.datamancy.net', 'donetick.datamancy.net'})
HEXSHA = re.compile(r'[a-f0-9]{64}\Z')


def original_bridge(context, host):
    """Return only the separately audited private address; never change URL/Host/SNI.

    Must be called in RESTORE only. The controller must have stopped the source listener,
    proved target isolation and attached just this case's native/browser/device network.
    """
    require(host in HOSTS and isinstance(context.get('bridge'), dict), 'missing exact approved host bridge')
    bridge = context['bridge']
    require(bridge.get('originalHost') == host and bridge.get('port') == 443 and
            bridge.get('caFile') == context.get('caFile') and
            isinstance(bridge.get('clientNetwork'), str) and
            re.fullmatch(r'[a-z][a-z0-9-]{0,39}', bridge['clientNetwork']) and
            all(isinstance(bridge.get(k), str) and HEXSHA.fullmatch(bridge[k]) for k in
                ('sourceStoppedProofSha256', 'targetIsolationProofSha256')) and
            bridge['sourceStoppedProofSha256'] != bridge['targetIsolationProofSha256'] and
            bridge['targetIsolationProofSha256'] == context.get('targetIsolationProofSha256'),
            'restricted bridge stopped-source/isolation/CA binding changed')
    address = ipaddress.ip_address(bridge['address'])
    require(address.version == 4 and address.is_private and not address.is_loopback and
            not address.is_link_local and not address.is_multicast and
            not address.is_unspecified and not address.is_reserved,
            'restricted bridge is not an approved generation-local private IPv4 listener')
    return str(address)


def sealed_account(context, key, *, user_pattern=r'[a-z][a-z0-9_.-]{2,45}'):
    """Credential body never enters argv, stdout, exception text or evidence."""
    account = decode(private(context[key]))
    require(isinstance(account, dict) and set(account) == {'username', 'password'} and
            isinstance(account['username'], str) and re.fullmatch(user_pattern, account['username']) and
            isinstance(account['password'], str) and HEXSHA.fullmatch(account['password']),
            'invalid or unsealed business original-account input')
    return account


def original_leaf(context):
    leaf = context.get('sourceLeafSha256')
    require(isinstance(leaf, str) and HEXSHA.fullmatch(leaf), 'original source certificate leaf not bound')
    return leaf


def browser_args(context, host, phase):
    require(host in HOSTS and context['origin'] == 'https://' + host + '/',
            'foreign official browser origin')
    browser = Path(context['browserExecutable'])
    require(browser.is_absolute() and browser.is_file() and not browser.is_symlink() and
            isinstance(context.get('browserSha256'), str) and HEXSHA.fullmatch(context['browserSha256']) and
            hashlib.sha256(browser.read_bytes()).hexdigest() == context['browserSha256'],
            'installed Chromium bytes not pinned')
    original_leaf(context)
    args = ['--no-first-run', '--disable-background-networking', '--disable-sync', '--no-default-browser-check']
    if phase == 'RESTORE':
        address = original_bridge(context, host)
        extra = ''
        if context.get('sourceIdentityLeafSha256') is not None:
            issuer = context.get('issuerBridge'); bridge = context['bridge']
            require(isinstance(issuer, dict) and issuer.get('originalHost') == 'auth.datamancy.net' and
                    issuer.get('port') == 443 and issuer.get('address') == address and
                    issuer.get('clientNetwork') == bridge['clientNetwork'] and
                    issuer.get('caFile') == bridge['caFile'] and
                    issuer.get('sourceStoppedProofSha256') == bridge['sourceStoppedProofSha256'] and
                    issuer.get('targetIsolationProofSha256') == bridge['targetIsolationProofSha256'] and
                    issuer.get('sourceLeafSha256') == context['sourceIdentityLeafSha256'],
                    'SSO issuer does not bind this same stopped-source isolated original bridge')
            extra = ',MAP auth.datamancy.net ' + address
        if context.get('sourceGatewayLeafSha256') is not None:
            gateway = context.get('gatewayBridge'); bridge = context['bridge']
            require(isinstance(gateway, dict) and
                    gateway.get('originalHost') == 'keycloak-auth.datamancy.net' and
                    gateway.get('port') == 443 and gateway.get('address') == address and
                    gateway.get('clientNetwork') == bridge['clientNetwork'] and
                    gateway.get('caFile') == bridge['caFile'] and
                    gateway.get('sourceStoppedProofSha256') == bridge['sourceStoppedProofSha256'] and
                    gateway.get('targetIsolationProofSha256') == bridge['targetIsolationProofSha256'] and
                    gateway.get('sourceLeafSha256') == context['sourceGatewayLeafSha256'],
                    'SSO gateway does not bind this same original isolated bridge')
            extra += ',MAP keycloak-auth.datamancy.net ' + address
        args.append('--host-resolver-rules=MAP ' + host + ' ' + address + extra + ',EXCLUDE localhost')
    else:
        require(phase == 'INSTALL' and context.get('bridge') is None and
                context.get('issuerBridge') is None,
                'browser install cannot inherit restored original-host mapping')
    return str(browser), args


def bookstack_browser_args(context, phase):
    """Fixed BookStack OIDC browser exception: TWO original public SNI hosts, ONE
    QClient /32 and the same journalled Caddy client-only 443 succession.

    No broad DNS override, wildcard, host trust bypass, unrelated native edge or
    mutation of the source listener. The selected graph's Caddy and Keycloak
    leaves are separately verified against the current generation's CA bundle.
    """
    hosts = ('auth.datamancy.net', 'bookstack.datamancy.net')
    require(context.get('approvedHosts') == list(hosts) and
            isinstance(context.get('sourceIdentityLeafSha256'), str) and
            HEXSHA.fullmatch(context['sourceIdentityLeafSha256']) and
            context['sourceIdentityLeafSha256'] != original_leaf(context),
            'BookStack two exact original source hostname/leaf revisions absent')
    executable, args = browser_args(context, 'bookstack.datamancy.net', phase)
    if phase == 'RESTORE':
        issuer = context.get('issuerBridge')
        books = context['bridge']
        require(isinstance(issuer, dict) and issuer.get('originalHost') == hosts[0] and
                issuer.get('port') == 443 and issuer.get('address') == books['address'] and
                issuer.get('clientNetwork') == books['clientNetwork'] and
                issuer.get('sourceStoppedProofSha256') == books['sourceStoppedProofSha256'] and
                issuer.get('targetIsolationProofSha256') == books['targetIsolationProofSha256'] and
                issuer.get('caFile') == books['caFile'] and
                issuer.get('sourceLeafSha256') == context['sourceIdentityLeafSha256'],
                'Keycloak original issuer is not on the SAME restricted BookStack QClient bridge')
        args[-1] = ('--host-resolver-rules=MAP bookstack.datamancy.net ' +
                    original_bridge(context, 'bookstack.datamancy.net') +
                    ',MAP auth.datamancy.net ' + issuer['address'] + ',EXCLUDE localhost')
    else:
        require(context.get('issuerBridge') is None,
                'original install cannot inherit an issuer restore bridge')
    return executable, args


class PrivateHostSession:
    """Native TLS with exact original Host/SNI and original certificate leaf on an audited bridge.

    Caller owns method/path allowlist, credentials, attempted-intent and native readback.
    Never follows redirects or logs headers/bodies; no TLS verification disable or proxy.
    """
    def __init__(self, context, host, phase):
        require(host in HOSTS and context['origin'] == 'https://' + host + '/' and
                phase in {'INSTALL', 'RESTORE'}, 'foreign native business site')
        self.host = host
        self.address = original_bridge(context, host) if phase == 'RESTORE' else host
        if phase == 'INSTALL':
            require(context.get('bridge') is None, 'install must not redirect original hostname')
        self.leaf = original_leaf(context)
        self.context = ssl.create_default_context(cadata=private(context['caFile']).decode())

    def request(self, method, path, headers=None, body=None, expected=(200,), erpLogin=False):
        require((not erpLogin or self.host == 'erp.datamancy.net' and
                method == 'POST' and path == '/api/method/login') and
                method in {'GET', 'POST', 'PUT'} and isinstance(path, str) and
                path.startswith('/api/') and
                not any(value in path for value in ('..', '#', '\\', '%2f')) and
                (body is None or isinstance(body, bytes) and len(body) <= 2 * 1024 * 1024),
                'unsafe native business request')
        host = self.host; address = self.address; leaf = self.leaf; context = self.context
        class Connection(http.client.HTTPSConnection):
            def connect(transport):
                raw = socket.create_connection((address, 443), transport.timeout)
                try:
                    transport.sock = context.wrap_socket(raw, server_hostname=host)
                    require(hashlib.sha256(transport.sock.getpeercert(binary_form=True)).hexdigest() == leaf,
                            'original business certificate identity changed')
                except BaseException:
                    raw.close()
                    raise
        transport = Connection(host, 443, context=context, timeout=20)
        safe = {'Host': host, 'Accept': 'application/json', 'Cache-Control': 'no-store'}
        if headers:
            require(all(k in {'Authorization', 'Content-Type', 'Cookie'} and isinstance(v, str) and
                        '\n' not in v and '\r' not in v and
                        (k != 'Cookie' or
                         self.host == 'erp.datamancy.net' and
                         re.fullmatch(r'_p0v3_edge=[A-Za-z0-9._~-]{24,512}(?:; sid=[A-Za-z0-9._~-]{24,512})?', v) or
                         self.host == 'donetick.datamancy.net' and
                         re.fullmatch(r'_p0v3_edge=[A-Za-z0-9._~-]{24,512}', v)) for k, v in headers.items()),
                    'foreign native request header')
            safe.update(headers)
        try:
            transport.request(method, path, body=body, headers=safe)
            reply = transport.getresponse()
            payload = reply.read(2 * 1024 * 1024 + 1)
            require(len(payload) <= 2 * 1024 * 1024 and reply.status in expected,
                    'native business acknowledgement uncertain or denied')
            if erpLogin:
                jar = SimpleCookie()
                jar.load(reply.getheader('Set-Cookie', ''))
                sid = jar.get('sid')
                require(sid is not None and re.fullmatch(r'[A-Za-z0-9._~-]{24,512}', sid.value),
                        'native ERP session acknowledgement missing')
                return (decode(payload), 'sid=' + sid.value)
            return decode(payload) if payload else {}
        finally:
            transport.close()


def assert_case(request, service, surface, variants, base_assertions):
    invocation = request['invocation']; phase = invocation['binding']['phase']
    require(request.get('schemaVersion') == 1 and service in {'bookstack', 'donetick',
        'erpnext', 'firefly-iii', 'forgejo'} and invocation['serviceId'] == service and
        invocation['surface'] == surface and invocation['variant'] in variants and
        phase in {'INSTALL', 'RESTORE'}, 'foreign A09 business invocation')
    required = set(base_assertions)
    if phase == 'RESTORE':
        required.update({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
    require(set(invocation['requiredAssertions']) == required,
            'A09 required native/client assertions changed')
    return phase, required

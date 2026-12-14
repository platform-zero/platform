#!/usr/bin/env python3
"""TLS and public issuer metadata only. Run independently off LAN to check actual DNS and ingress."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import time

from policy import DIRECT_HOST, HOSTS, ISSUER, PROFILES, hosts_for

AUTH = 'auth.datamancy.net'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def connect(port, host, ctx, fingerprint, public=None):
    address = '127.0.0.1'
    if public is not None:
        rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        require(port == 443 and {r[4][0] for r in rows} == {public}, 'unexpected DNS answer for '+host)
        address = public
    with socket.create_connection((address, port), timeout=6) as raw:
        tls = ctx.wrap_socket(raw, server_hostname=host)
    if hashlib.sha256(tls.getpeercert(binary_form=True)).digest() != fingerprint:
        tls.close()
        raise RuntimeError('unexpected edge leaf')
    return tls


def metadata(port, ctx, fingerprint, path, *, status=200, public=None):
    with connect(port, AUTH, ctx, fingerprint, public) as tls:
        tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {AUTH}\r\nConnection: close\r\n\r\n'.encode('ascii'))
        with http.client.HTTPResponse(tls) as response:
            response.begin()
            require(response.status == status, f'unexpected edge metadata status: {response.status}')
            if status == 200:
                require(response.headers.get_content_type() == 'application/json', 'metadata type mismatch')
                return json.loads(response.read(131072))


def check_issuer(doc):
    require(doc.get('issuer') == ISSUER, 'wrong issuer')
    for field, suffix in [('authorization_endpoint','auth'), ('token_endpoint','token'),
                          ('jwks_uri','certs'), ('end_session_endpoint','logout')]:
        require(doc.get(field) == ISSUER+'/protocol/openid-connect/'+suffix, 'foreign OIDC endpoint')
    require('S256' in doc.get('code_challenge_methods_supported', []), 'no S256')


def ready(port, ctx, fingerprint, host, public):
    # Socket activation and Caddy reload may take a moment. Never follow redirects.
    for attempt in range(10):
        try:
            with connect(port, host, ctx, fingerprint, public):
                break
        except (ConnectionError, ssl.SSLEOFError):
            if attempt == 9:
                raise
            time.sleep(.5)


def verify_edge(port, ctx, fingerprint, public=None, *, profile='sso'):
    hosts_for(profile)
    if profile == 'direct':
        verify_direct(port, ctx, fingerprint, public)
        return
    ready(port, ctx, fingerprint, AUTH, public)
    for host in HOSTS:
        with connect(port, host, ctx, fingerprint, public):
            pass
    doc = metadata(port, ctx, fingerprint, '/realms/p0v3/.well-known/openid-configuration', public=public)
    check_issuer(doc)
    jwks = metadata(port, ctx, fingerprint, '/realms/p0v3/protocol/openid-connect/certs', public=public)
    require(any(k.get('use') == 'sig' and k.get('alg') == 'RS256' and k.get('kty') == 'RSA'
                and k.get('n') and k.get('e') for k in jwks.get('keys', [])), 'no RS256 issuer key')
    for path in ('/admin/', '/realms/master/.well-known/openid-configuration'):
        metadata(port, ctx, fingerprint, path, status=404, public=public)
    print(f'Validated {len(HOSTS)} SNI names, Keycloak discovery, JWKS and admin exclusions', flush=True)


def verify_direct(port, ctx, fingerprint, public):
    ready(port, ctx, fingerprint, DIRECT_HOST, public)
    for origin, status in [('https://localhost', 200), ('https://unrelated.invalid', 403)]:
        with connect(port, DIRECT_HOST, ctx, fingerprint, public) as tls:
            tls.sendall((f'GET /api/v1/resource HTTP/1.1\r\nHost: {DIRECT_HOST}\r\n'
                         f'Origin: {origin}\r\nConnection: close\r\n\r\n').encode('ascii'))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                require(response.status == status, f'unexpected native resource status: {response.status}')
                allowed = response.getheader('Access-Control-Allow-Origin')
                if status == 200:
                    require(allowed == origin and response.headers.get_content_type() == 'application/json' and
                            json.loads(response.read(16384)).get('is_user_creation_disabled') is True,
                            'native WebView origin or signup policy mismatch')
                else:
                    require(allowed is None, 'unexpected foreign origin allowed')
    print('Validated native DoneTick TLS, exact WebView CORS and disabled signup', flush=True)


def external_verification(public_ip, fingerprint, profile, receipt=None):
    hosts = hosts_for(profile)
    require(public_ip.is_global and not public_ip.is_multicast, 'public IPv4 required')
    require(re.fullmatch('[0-9a-f]{64}', fingerprint), 'leaf SHA-256 required')
    require(not any(os.environ.get(name) for name in ('SSLKEYLOGFILE','SSL_CERT_FILE','SSL_CERT_DIR')),
            'public verification requires ordinary system trust and no TLS key logging')
    verify_edge(443, ssl.create_default_context(), bytes.fromhex(fingerprint), str(public_ip), profile=profile)
    if receipt is not None:
        # Attach the true test location separately. The same code can run on either side of a NAT.
        result = dict(schema=1, tier='public-https-infrastructure', time=datetime.now(timezone.utc).isoformat(),
                      authMode=profile, publicIPv4=str(public_ip), leafSha256=fingerprint,
                      hostCount=len(hosts), issuer=ISSUER if profile=='sso' else None, journeys=0)
        with receipt.open('x', encoding='utf-8') as out:
            json.dump(result, out, sort_keys=True)
            out.write('\n')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-ip', required=True, type=ipaddress.IPv4Address)
    parser.add_argument('--leaf-sha256', required=True)
    parser.add_argument('--profile', choices=PROFILES, default='sso')
    parser.add_argument('--receipt', type=Path, help='new JSON path; record the test location separately')
    args = parser.parse_args()
    external_verification(args.public_ip, args.leaf_sha256, args.profile, args.receipt)

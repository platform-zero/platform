"""TLS admission and local Playwright subprocess for a no-NIC loopback relay."""
import hashlib
import os
from contextlib import contextmanager, suppress
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
from types import ModuleType

HEX = re.compile(r'[a-f0-9]{64}')
PUBLIC_CA = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----\r?\n?')


def need(ok):
    if not ok:
        raise ValueError('private relay contract refused')


def canonical(path):
    need(path.is_absolute() and path.resolve(strict=True) == path)
    return path


def load_identity(path, expected_sha):
    """Use the selected existing guest helper byte-for-byte, not an edited guard."""
    need(path.name == 'guest_keycloak_browser.py' and HEX.fullmatch(expected_sha))
    raw = canonical(path).read_bytes()
    need(hashlib.sha256(raw).hexdigest() == expected_sha)
    helper = ModuleType('selected_guest_keycloak_browser')
    helper.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), helper.__dict__)
    return helper


def admit_browser(browser, digest, module):
    need(canonical(module).is_dir() and canonical(browser).is_file() and
         HEX.fullmatch(digest) and os.access(browser, os.X_OK))
    with browser.open('rb') as stream:
        need(stream.read(4) == b'\x7fELF')
        stream.seek(0)
        need(hashlib.file_digest(stream, 'sha256').hexdigest() == digest)


class PinnedIssuer:
    """Check the leaf again on every direct issuer request, before sending HTTP."""
    def __init__(self, context, host, leaf):
        self.context, self.host, self.leaf = context, host, leaf

    def wrap_socket(self, sock, *, server_hostname):
        need(server_hostname == self.host)
        tls = self.context.wrap_socket(sock, server_hostname=self.host)
        try:
            need(('DNS', self.host) in tls.getpeercert().get('subjectAltName', ()) and
                 hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == self.leaf)
            return tls
        except BaseException:
            tls.close()
            raise


def relay_trust(identity, root, endpoints, authorities, *, forgejo_only=False, sogo_only=False):
    """The controller supplies independent pins, not TOFU from this listener."""
    need(not (forgejo_only and sogo_only))
    if forgejo_only or sogo_only:
        host, ca = ('forgejo.p0.home.arpa', 'caddy') if forgejo_only else ('groupware.p0.home.arpa', 'groupware')
        need(set(endpoints) == {host} and set(authorities) == {ca} and endpoints[host]['authority'] == ca)
    trusts = {}
    for index, (name, ca) in enumerate(authorities.items()):
        need(PUBLIC_CA.fullmatch(ca))
        path = root / f'public-ca-{index}.pem'
        path.write_bytes(ca)
        trusts[name] = (path, identity.trust_context(path))
    for host, p in endpoints.items():
        need(re.fullmatch(r'[a-z0-9-]+\.p0\.home\.arpa', host))
        ca = p['authority']
        need(identity.sha(authorities[ca]) == p['caSha256'] and HEX.fullmatch(p['leafDerSha256']))
        with socket.create_connection(('127.0.0.1', 443), timeout=8) as sock:
            with trusts[ca][1].wrap_socket(sock, server_hostname=host) as tls:
                # Require the selected name as SAN (no common-name fallback).
                need(('DNS', host) in tls.getpeercert().get('subjectAltName', ()) and
                     identity.sha(tls.getpeercert(binary_form=True)) == p['leafDerSha256'])
    if forgejo_only or sogo_only:
        return trusts
    path, context = trusts['identity']
    trusts['identity'] = path, PinnedIssuer(context, identity.HOST, endpoints[identity.HOST]['leafDerSha256'])
    return trusts


@contextmanager
def driver(identity, script, module, browser, mode):
    with subprocess.Popen(['/usr/bin/node', script, module, browser, mode], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True) as process:
        pipe = identity.BrowserPipe(process)
        try:
            yield pipe
            process.stdin.close()
            need(process.wait(timeout=10) == 0 and not pipe.pending and
                 select.select([process.stdout], [], [], 1)[0] and not os.read(process.stdout.fileno(), 1))
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            raise

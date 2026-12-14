#!/usr/bin/env python3
"""Cloudflare DNS-only leases for datamancy.net; no zone edits, wildcard changes or upserts."""
import argparse
from contextlib import contextmanager
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import secrets
import ssl
import stat
import subprocess as sp
import tempfile
import time
from urllib.parse import urlencode

from policy import PROFILES, ZONE, hosts_for

STATE = Path.home()/'.local/state/p0-domain'
TOKEN = Path.home()/'.config/p0/cloudflare-token'


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def private(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = path.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid() and not meta.st_mode & 0o077,
            'unsafe operator directory')
    return path


def identifier(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{32}', value), 'invalid Cloudflare identifier')
    return value


class Cloud:
    def __init__(self):
        require(not os.environ.get('SSLKEYLOGFILE'), 'TLS key logging is not allowed')
        private(TOKEN.parent)
        meta = TOKEN.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and not meta.st_mode & 0o077
                and meta.st_nlink == 1 and meta.st_size < 256, 'unsafe Cloudflare credential file')
        self.token = TOKEN.read_text().strip()
        require(re.fullmatch('[A-Za-z0-9_-]{32,200}', self.token), 'invalid credential file')
        zone, = self.request('GET', '/zones?name='+ZONE)
        require(zone['name'] == ZONE and zone['status'] == 'active', 'expected active datamancy.net zone')
        self.base = '/zones/'+identifier(zone['id'])+'/dns_records'
        self.nameservers = zone['name_servers']

    def request(self, method, path, body=None):
        # Never follow redirects, use proxy environment variables, or echo upstream bodies.
        conn = http.client.HTTPSConnection('api.cloudflare.com', timeout=20, context=ssl.create_default_context())
        try:
            conn.request(method, '/client/v4'+path, json.dumps(body) if body else None,
                         {'Authorization': 'Bearer '+self.token, 'Content-Type': 'application/json',
                          'User-Agent': 'p0-disposable-edge/1'})
            response = conn.getresponse()
            require(200 <= response.status < 300, f'Cloudflare {method} refused: HTTP {response.status}')
            data = json.loads(response.read(1048576))
            require(data['success'] is True and data.get('result_info', {}).get('total_pages', 1) <= 1,
                    'incomplete Cloudflare response')
            return data['result']
        finally:
            conn.close()

    def records(self, name=None):
        params = {'per_page': 500}
        if name:
            params['name'] = name
        return self.request('GET', self.base+'?'+urlencode(params))

    def propagated(self, name, value):
        require(self.nameservers and all(re.fullmatch(r'[a-z0-9-]+\.ns\.cloudflare\.com', ns)
                                        for ns in self.nameservers), 'unrecognized authoritative servers')
        until = time.monotonic()+150
        for ns in self.nameservers:
            while True:
                answer = sp.run(['/usr/bin/dig', '+norecurse', '+short', '+time=3', '+tries=1', '@'+ns, name+'.', 'TXT'],
                                capture_output=True, text=True, timeout=10)
                if answer.returncode == 0 and '"'+value+'"' in answer.stdout.splitlines():
                    break
                require(time.monotonic() < until, 'DNS challenge did not propagate')
                time.sleep(3)


def valid(kind, name, value, *, profile='sso'):
    hosts = hosts_for(profile)
    if kind == 'TXT':
        require(name in {'_acme-challenge.'+h for h in hosts} and re.fullmatch('[A-Za-z0-9_-]{43}', value),
                'invalid DNS-01 challenge')
    else:
        require(kind == 'A' and name in hosts and ipaddress.IPv4Address(value).is_global
                and not ipaddress.IPv4Address(value).is_multicast, 'unapproved public address or host')


def matches(row, lease):
    # Cloudflare uses DNS presentation syntax for TXT (one quoted string).
    actual = dict(row)
    if lease['type'] == 'TXT' and actual.get('content') == '"'+lease['content']+'"':
        actual['content'] = lease['content']
    return (all(actual.get(k) == v for k, v in lease.items()) and not row.get('proxied', False)
            and not row.get('tags') and row.get('ttl') == 120)


class Leases:
    """Only remove our exact record. Preserve conflicting or manually changed records."""
    def __init__(self, api, state=STATE, *, profile='sso'):
        self.api = api
        self.profile = profile
        self.hosts = hosts_for(profile)
        self.directory = private(private(state)/'dns')

    def create(self, kind, name, value):
        valid(kind, name, value, profile=self.profile)
        path = self.directory/name
        require(not self.api.records(name), 'DNS name is already in use: '+name)
        row = {'type': kind, 'name': name, 'content': value, 'comment': 'p0-lease-'+secrets.token_hex(16)}
        # Record intent before POST so even a lost reply can be reconciled.
        with path.open('x') as f:
            json.dump(row, f)
            f.flush()
            os.fsync(f.fileno())
        body = dict(row, ttl=120, proxied=False)
        if kind == 'TXT':
            body['content'] = '"'+value+'"'
        created = self.api.request('POST', self.api.base, body)
        require(matches(created, row), 'unexpected DNS create response')
        row['id'] = identifier(created['id'])
        with tempfile.NamedTemporaryFile('w', dir=self.directory, delete=False) as f:
            json.dump(row, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, path)

    def remove(self, kind, name, value):
        valid(kind, name, value, profile=self.profile)
        path = self.directory/name
        if not path.exists():
            return
        lease = json.loads(path.read_text())
        require((lease['type'], lease['name'], lease['content']) == (kind, name, value)
                and re.fullmatch('p0-lease-[a-f0-9]{32}', lease['comment']), 'foreign lease')
        rows = self.api.records(name)
        if rows:
            owned = [row for row in rows if matches(row, lease)]
            require(len(owned) == 1, 'DNS ownership changed; not deleting '+name)
            key = identifier(owned[0]['id'])
            result = self.api.request('DELETE', self.api.base+'/'+key)
            require(result.get('id') == key, 'unconfirmed DNS cleanup')
        path.unlink()

    def clean(self, kind):
        failures = []
        for path in self.directory.iterdir():
            if path.name not in self.hosts and path.name not in {'_acme-challenge.'+h for h in self.hosts}:
                continue
            row = json.loads(path.read_text())
            if row['type'] == kind:
                try:
                    self.remove(kind, path.name, row['content'])
                except Exception:
                    failures.append(path.name)
        require(not failures, 'review pending DNS leases: '+', '.join(failures))

    def preflight(self, address):
        valid('A', self.hosts[0], address, profile=self.profile)
        records = self.api.records()
        for name in (ZONE, '*.'+ZONE, 'mail.'+ZONE):
            a, = [r for r in records if r['type'] == 'A' and r['name'] == name]
            require(a['content'] == address and a['proxied'] == (name != 'mail.'+ZONE), 'zone baseline changed')
        require(not any(r['name'] in self.hosts for r in records), 'existing DNS record on a planned host')

    @contextmanager
    def published(self, address, *, stopped=None):
        with lock('publication'):
            self.preflight(address)
            require(not any((self.directory/name).exists() for name in self.hosts), 'pending A record leases')
            try:
                for name in self.hosts:
                    if stopped is not None and stopped.is_set():
                        raise InterruptedError('publication canceled')
                    self.create('A', name, address)
                yield
            finally:
                self.clean('A')


@contextmanager
def lock(name):
    with (private(STATE)/(name+'.lock')).open('a') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def challenge(leases, host, value):
    name = '_acme-challenge.'+host
    valid('TXT', name, value, profile=leases.profile)
    try:
        leases.create('TXT', name, value)
        leases.api.propagated(name, value)
    except Exception:
        leases.remove('TXT', name, value)
        raise


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['auth', 'cleanup', 'check', 'probe', 'recover-a', 'recover-txt'])
    parser.add_argument('--ipv4')
    parser.add_argument('--profile', choices=PROFILES, default='sso')
    args = parser.parse_args()
    leases = Leases(Cloud(), profile=args.profile)
    if args.action == 'check':
        leases.preflight(args.ipv4)
        print('Verified zone and unoccupied public hosts; no DNS writes.')
    elif args.action == 'probe':
        with lock('issuance'):
            value = secrets.token_urlsafe(32)
            host = 'auth.'+ZONE if args.profile == 'sso' else leases.hosts[0]
            try:
                challenge(leases, host, value)
            finally:
                leases.remove('TXT', '_acme-challenge.'+host, value)
            print('Verified temporary TXT creation, propagation and removal.')
    elif args.action.startswith('recover-'):
        kind = args.action.split('-')[1].upper()
        with lock('publication' if kind == 'A' else 'issuance'):
            leases.clean(kind)
    else:
        host = os.environ['CERTBOT_IDENTIFIER']
        value = os.environ['CERTBOT_VALIDATION']
        if args.action == 'auth':
            challenge(leases, host, value)
        else:
            leases.remove('TXT', '_acme-challenge.'+host, value)


if __name__ == '__main__':
    main()

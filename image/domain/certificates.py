#!/usr/bin/env python3
"""Host-only Let's Encrypt DNS-01 certificate management. No Cloudflare secret enters Certbot or QEMU."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import resource
import shlex
import ssl
import stat
import subprocess as sp
import tempfile

from cloud import Cloud, Leases, lock, private, require, STATE
from policy import PROFILES, hosts_for

HERE = Path(__file__).resolve().parent
CERTBOT = Path.home()/'.local/share/p0-domain/certbot/bin/certbot'
SERVER = 'https://acme-v02.api.letsencrypt.org/directory'
ISRG = (Path('/etc/ssl/certs/ISRG_Root_X1.pem'), Path('/etc/ssl/certs/ISRG_Root_X2.pem'))


def lineage(profile):
    hosts_for(profile)  # Reject unreviewed names before resolving any filesystem path.
    return 'p0-datamancy-'+profile


def verified_leaf(live=None, anchors=ISRG, *, profile='sso'):
    hosts = hosts_for(profile)
    if live is None:
        live = STATE/'config/live'/lineage(profile)
    # Copy a single snapshot to tmpfs, then verify those bytes, including SAN
    # equality (not merely coverage by a wildcard) and possession of the key.
    key_path = live/'privkey.pem'
    meta = key_path.stat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and not meta.st_mode & 0o077
            and meta.st_size <= 8192, 'unsafe private key')
    chain, key = (live/'fullchain.pem').read_bytes(), key_path.read_bytes()
    blocks = re.findall(rb'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----', chain)
    require(len(chain) <= 32768 and len(blocks) >= 2 and b''.join(chain.split()) == b''.join(b''.join(blocks).split()),
            'expected a complete PEM chain')
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        leaf, intermediates, roots, secret = (Path(tmp)/p for p in ('leaf', 'intermediates', 'roots', 'key'))
        leaf.write_bytes(blocks[0]+b'\n')
        intermediates.write_bytes(b'\n'.join(blocks[1:])+b'\n')
        roots.write_bytes(b'\n'.join(f.read_bytes() for f in anchors))
        secret.write_bytes(key)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(leaf, secret, password=b'')
        sp.run(['openssl', 'verify', '-purpose', 'sslserver', '-trusted', roots, '-untrusted', intermediates, leaf],
               check=True, capture_output=True, timeout=8)
        sp.run(['openssl', 'x509', '-in', leaf, '-noout', '-checkend', '86400'], check=True, capture_output=True, timeout=8)
        san = sp.check_output(['openssl', 'x509', '-in', leaf, '-noout', '-ext', 'subjectAltName'], text=True, timeout=8)
        require(sorted(item.strip() for item in san.partition('\n')[2].split(',')) == ['DNS:'+host for host in hosts],
                'certificate SAN set differs from the reviewed edge')
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(blocks[0].decode('ascii'))).digest()
    return chain, key, fingerprint


def command(action, agree, *, profile='sso'):
    args = [CERTBOT, action, '--server', SERVER, '--non-interactive', '--config', '/dev/null',
            '--config-dir', STATE/'config', '--work-dir', STATE/'work', '--logs-dir', STATE/'logs',
            '--cert-name', lineage(profile), '--no-directory-hooks']
    if action == 'certonly':
        require(agree, 'operator acceptance of the Let’s Encrypt subscriber agreement required')
        hook = shlex.join(['/usr/bin/python3', '-B', str(HERE/'cloud.py'), '--profile', profile])
        args += ['--agree-tos', '--key-type', 'ecdsa', '--manual', '--preferred-challenges', 'dns',
                 '--manual-auth-hook', hook+' auth', '--manual-cleanup-hook', hook+' cleanup',
                 '--domains', ','.join(hosts_for(profile)), '--keep-until-expiring']
    elif action == 'renew' and not agree:
        args.append('--no-random-sleep-on-renew')  # The systemd timer supplies jitter.
    else:
        raise ValueError('invalid Certbot action')
    return args


def run(action, agree=False, *, profile='sso'):
    args = command(action, agree, profile=profile)
    with lock('issuance'):
        private(STATE)
        if action == 'renew':
            require((STATE/'config/renewal'/(lineage(profile)+'.conf')).is_file(), 'no managed lineage')
        leases = Leases(Cloud(), profile=profile)
        leases.clean('TXT')
        try:
            # Certbot keeps a private log under STATE. Never echo hook values, DNS
            # API errors, account material or ACME responses to systemd/journals.
            result = sp.run(args, cwd=STATE, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                            env={'HOME': str(Path.home()), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
            require(result.returncode == 0, 'Certbot failed; check the private Certbot log')
        finally:
            leases.clean('TXT')
        verified_leaf(profile=profile)
        print('Managed certificate: exact SANs, signing chain, expiry and key verified.')


if __name__ == '__main__':
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['issue', 'renew', 'check'])
    parser.add_argument('--agree-tos', action='store_true', help='accept the Let’s Encrypt subscriber agreement for initial registration')
    parser.add_argument('--profile', choices=PROFILES, default='sso')
    args = parser.parse_args()
    if args.command == 'check':
        verified_leaf(profile=args.profile)
        print('Managed leaf verified.')
    else:
        run('certonly' if args.command == 'issue' else 'renew', args.agree_tos, profile=args.profile)

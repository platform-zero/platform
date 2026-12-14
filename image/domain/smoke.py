#!/usr/bin/env python3
"""One isolated boot, real Keycloak discovery and live leaf rollover. No public port or journey."""
import argparse
import hashlib
import os
from pathlib import Path
import ssl
import subprocess as sp
import tempfile

from appliance import boot
from leaf_link import provision
from verify import verify_edge
from policy import HOSTS


def mock_leaf(work):
    cert, key = work/'leaf.pem', work/'private.pem'
    sp.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '1', '-subj', '/CN=auth.datamancy.net', '-addext',
            'subjectAltName='+','.join('DNS:'+h for h in HOSTS), '-out', cert, '-keyout', key],
           check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    ctx = ssl.create_default_context(cafile=cert)
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest()
    return cert.read_bytes(), key.read_bytes(), ctx, fingerprint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with boot(args.image, args.sha256, args.scratch) as (port, link):
        previous = None
        for _ in range(2):
            with tempfile.TemporaryDirectory(dir='/dev/shm') as work:
                chain, key, ctx, fingerprint = mock_leaf(Path(work))
                if previous == fingerprint:
                    raise RuntimeError('test leaf did not rotate')
                provision(link, chain, key)
                verify_edge(port, ctx, fingerprint)
                previous = fingerprint
    print('Domain infrastructure smoke only: ephemeral test TLS, no public ingress or client results.')


if __name__ == '__main__':
    main()

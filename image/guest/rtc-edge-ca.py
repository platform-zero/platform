#!/usr/bin/python3
"""Export only Caddy's public local CA, from its loopback API, for the RTC authorizer."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile

DEST = Path('/run/p0-rtc-edge/root.pem')
CERT = re.compile(rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END CERTIFICATE-----\n?')


def install():
    os.umask(0o077)
    # No volume containing Caddy's private CA key is ever mounted in the caller.
    result = sp.run(['/usr/bin/podman', 'exec', 'p0v3-vm-caddy', '/usr/bin/curl', '--disable',
                     '--silent', '--show-error', '--fail', '--noproxy', '*', '--max-time', '5',
                     '--max-filesize', '16384', 'http://127.0.0.1:2019/pki/ca/local'],
                    stdout=sp.PIPE, check=True, timeout=15)
    body = json.loads(result.stdout)
    cert = body['root_certificate'].encode('ascii')
    if body['id'] != 'local' or len(cert) > 8192 or not CERT.fullmatch(cert):
        raise ValueError('invalid edge CA response')
    DEST.parent.mkdir(mode=0o700, exist_ok=True)
    st = DEST.parent.lstat()
    if (st.st_uid, st.st_gid, st.st_mode) != (0, 0, 0o40700):
        raise ValueError('unsafe runtime trust directory')
    with tempfile.NamedTemporaryFile(dir=DEST.parent) as tmp:
        tmp.write(cert); tmp.flush()
        ext = sp.check_output(['openssl', 'x509', '-in', tmp.name, '-noout', '-ext', 'basicConstraints'])
        if b'CA:TRUE' not in ext:
            raise ValueError('not a CA certificate')
        sp.run(['openssl', 'verify', '-check_ss_sig', '-no-CApath', '-no-CAstore', '-CAfile', tmp.name,
                tmp.name], check=True, stdout=sp.DEVNULL)
        os.fchmod(tmp.fileno(), 0o444)
        try:
            os.link(tmp.name, DEST)
        except FileExistsError:
            st = DEST.lstat()
            if (st.st_uid, st.st_gid, st.st_mode, st.st_nlink) != (0, 0, 0o100444, 1) or DEST.read_bytes() != cert:
                raise ValueError('changed runtime edge CA')


if __name__ == '__main__':
    install()

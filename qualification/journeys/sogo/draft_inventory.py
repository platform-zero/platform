"""Disposable shared SSO guest only. Observe the writer's unsent drafts once."""
import imaplib
import ipaddress
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess


def require(condition):
    if not condition:
        raise ValueError('unexpected private draft inventory')


def inventory(box):
    # EXAMINE, not SELECT. Never mark a draft seen, expunge or fetch mail.
    status, count = box.select('Drafts', readonly=True)
    require(status == 'OK' and count in ([b'1'], [b'2']))

    def search(flag):
        status, rows = box.uid('SEARCH', None, flag)
        require(status == 'OK' and isinstance(rows, list) and len(rows) == 1 and
                isinstance(rows[0], bytes) and len(rows[0]) <= 21)
        values = rows[0].split(b' ') if rows[0] else []
        require(len(values) <= 2 and len(set(values)) == len(values) and
                all(re.fullmatch(rb'[1-9][0-9]{0,9}', uid) and int(uid) < 2**32 for uid in values))
        return {int(uid) for uid in values}

    live = search('UNDELETED')
    deleted = search('DELETED')
    unseen = search('UNSEEN')
    require(len(live) == 1 and live.isdisjoint(deleted) and len(live | deleted) == int(count[0]))
    uid, = live
    require(all(old < uid for old in deleted) and live <= unseen <= live | deleted)
    return uid, ('single' if not deleted else 'deleted-unseen' if unseen & deleted else 'deleted-seen')


def observe():
    inputs = Path('/var/lib/p0/inputs')
    lines = (inputs/'sogo-session.env').read_text().splitlines()
    require([s for s in lines if s.startswith('P0_SOGO_PROFILE=')] == ['P0_SOGO_PROFILE=shared-site'])
    secret, = [s.partition('=')[2] for s in lines if s.startswith('P0_SOGO_WRITER_PASS=')]
    require(re.fullmatch('[a-f0-9]{64}', secret))
    address = subprocess.check_output(['podman','inspect','--format',
        '{{with index .NetworkSettings.Networks "p0v3-vm-net-mail-data"}}{{.IPAddress}}{{end}}',
        'p0v3-vm-mail'], timeout=5).decode('ascii').strip()
    require(ipaddress.IPv4Address(address).is_private)
    require(not os.environ.get('SSLKEYLOGFILE'))
    context = ssl.create_default_context(cafile=str(inputs/'mail-ca.pem'))
    require(not context.keylog_filename)

    class Mail(imaplib.IMAP4_SSL):
        def read(self, size):
            raise ValueError('unexpected literal')
        def readline(self):
            line=self.file.readline(4097)
            require(len(line)<=4096)
            return line
        def _create_socket(self, timeout):
            return context.wrap_socket(socket.create_connection((address, 2993), timeout), server_hostname='mail')

    with Mail('mail', ssl_context=context, timeout=8) as box:
        require(box.login('groupwriter@p0.home.arpa', secret)[0] == 'OK')
        del secret, lines
        return inventory(box)


if __name__ == '__main__':
    try:
        print('SOGO-DRAFT', *observe())
    except Exception:
        raise SystemExit(1) from None

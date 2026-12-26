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


def inventory(box,mark=lambda _:None):
    # EXAMINE, not SELECT. Never mark a draft seen, expunge or fetch mail.
    mark('draft-examine')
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

    mark('draft-search')
    live = search('UNDELETED')
    deleted = search('DELETED')
    unseen = search('UNSEEN')
    mark('draft-flags')
    require(len(live) == 1 and live.isdisjoint(deleted) and len(live | deleted) == int(count[0]))
    uid, = live
    require(all(old < uid for old in deleted) and live <= unseen <= live | deleted)
    return uid, ('single' if not deleted else 'deleted-unseen' if unseen & deleted else 'deleted-seen')


def observe(mark):
    return writer(lambda box:inventory(box,mark),mark)


def writer(verify,mark=lambda _:None):
    return synthetic_mailbox('writer',verify,mark)


def synthetic_mailbox(role,verify,mark=lambda _:None):
    linked=(os.environ.get('P0_CA_TRANSPORT')=='local' and os.environ.get('P0_LINKED_OBSERVER')=='1')
    # Only fixed synthetic bindings; the client never supplies a username.
    user={'writer':'groupwriter','sender':'postwriter','receiver':'postreader'}[role]
    inputs = Path('/var/lib/p0/inputs')
    lines = (inputs/'sogo-session.env').read_text().splitlines()
    require([s for s in lines if s.startswith('P0_SOGO_PROFILE=')] == ['P0_SOGO_PROFILE=shared-site'])
    secret, = [s.partition('=')[2] for s in lines if s.startswith('P0_SOGO_'+role.upper()+'_PASS=')]
    require(re.fullmatch('[a-f0-9]{64}', secret))
    mark('draft-endpoint')
    address = subprocess.check_output(['podman','inspect','--format',
        '{{with index .NetworkSettings.Networks "p0v3-vm-net-mail-data"}}{{.IPAddress}}{{end}}',
        'p0v3-vm-mail'], timeout=None if linked else 12).decode('ascii').strip()
    require(ipaddress.IPv4Address(address).is_private)
    require(not os.environ.get('SSLKEYLOGFILE'))
    mark('draft-tls')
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

    with Mail('mail', ssl_context=context, timeout=None if linked else 8) as box:
        mark('draft-login')
        require(box.login(user+'@p0.home.arpa', secret)[0] == 'OK')
        del secret, lines
        result=verify(box)
        mark('draft-close')
    return result


if __name__ == '__main__':
    stage='draft-profile'
    def mark(label):
        global stage
        stage=label
    try:
        print('SOGO-DRAFT', *observe(mark))
    except Exception:
        print('SOGO-REFUSED',stage,flush=True)
        raise SystemExit(1) from None

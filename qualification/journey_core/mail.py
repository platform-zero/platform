"""Read the current actor's verification link from their real private IMAPS inbox."""
import email
import html
import imaplib
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from urllib.parse import urlparse
from journey_routes import host


def main(role):
    if role not in {'owner','reader','outsider','subscriber','visitor','member-a','member-b','nonmember'}:
        raise ValueError('unknown role')
    p = Path(os.environ['PW_SITE'])
    login, password = (s.split('=',1)[1] for s in (p/f'{role}-mailbox').read_text().splitlines())
    ctx = ssl.create_default_context(cafile=str(p/'mail-ca.pem'))

    class Mail(imaplib.IMAP4_SSL):
        def _create_socket(self, timeout):
            return ctx.wrap_socket(socket.create_connection(('127.0.0.1',int(os.environ['PW_MAIL_PORT'])),timeout=timeout),server_hostname='mail')

    with Mail('mail', ssl_context=ctx, timeout=8) as box:
        box.login(login, password)
        for _ in range(40):
            if box.select('INBOX', readonly=True)[0] != 'OK':
                raise ValueError('inbox unavailable')
            status, ids = box.search(None,'ALL')
            if status != 'OK':
                raise ValueError('inbox search failed')
            for mid in reversed(ids[0].split()[-8:]):
                status, parts = box.fetch(mid, '(BODY.PEEK[])')
                if status != 'OK':
                    raise ValueError('could not read verification message')
                for part in email.message_from_bytes(parts[0][1]).walk():
                    if part.get_content_type() not in {'text/html','text/plain'}:
                        continue
                    text = html.unescape(part.get_payload(decode=True).decode(part.get_content_charset() or 'utf-8'))
                    for link in re.findall(r'https://[^\s<>"\']+',text):
                        parsed = urlparse(link)
                        if parsed.netloc == host('auth') and parsed.path == '/realms/p0v3/login-actions/action-token' and parsed.query.startswith('key='):
                            print(link); return
            time.sleep(1)
    raise ValueError('verification mail not received')


if __name__ == '__main__':
    try:
        main(sys.argv[1])
    except Exception:
        sys.exit('Private verification inbox failed')  # never log an action token or credentials

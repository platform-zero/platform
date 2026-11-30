"""Read one genuine Keycloak message from the commissioned owner's IMAPS INBOX.

Used only for first use in the no-NIC transport's private namespace. Never
print or persist message bodies, links, action tokens or mailbox credentials.
"""
import base64
from contextlib import contextmanager, suppress
from email import policy
from email.parser import BytesParser
import hashlib
import imaplib
import json
import re
import ssl
import time
from urllib.parse import parse_qsl, urlsplit

OWNER = 'labowner@p0.invalid'
MAILBOX = 'labowner@p0.home.arpa'
SENDER = 'p0verify@p0.home.arpa'
ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
PATH = '/realms/p0v3/login-actions/action-token'
LIMIT = 65536


def need(ok):
    if not ok:
        raise ValueError('private owner delivery refused')


WIKI_READERS = frozenset(n + '@p0.home.arpa' for n in ('wikieditora', 'wikieditorb', 'wikivisitor'))


def verification_link(raw, subject, *, recipient=OWNER):
    need(recipient == OWNER or recipient in WIKI_READERS)
    return _verification_link(raw, subject, recipient, 'account-console' if recipient == OWNER else 'wikijs')


def _verification_link(raw, subject, recipient, client_id):
    # Internal to the pinned first-use workers. Seafile's caller binds these
    # to one original V4 role at mailbox open, not to a URL supplied by a user.
    need(client_id in ('account-console', 'wikijs', 'p0v3-edge') and recipient != SENDER)
    need(0 < len(raw) <= LIMIT)
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    for field, required in [('From', SENDER), ('To', recipient)]:
        need(len(msg.get_all(field, [])) == 1)
        addr = msg[field].addresses
        need(len(addr) == 1 and addr[0].addr_spec == required)
    plain = [part for part in msg.walk() if part.get_content_type() == 'text/plain' and not part.get_filename()]
    need(len(plain) == 1)
    urls = re.findall(r'https?://[^\s<>\"]+', plain[0].get_content())
    links = [u for u in urls if u.startswith(ISSUER + '/login-actions/action-token?')]
    need(len(links) == 1 and len(links[0]) < 8192 and links[0].isascii())
    u = urlsplit(links[0]); need(u.scheme == 'https' and u.netloc == 'auth.p0.home.arpa' and u.path == PATH and not u.fragment)
    pairs = parse_qsl(u.query, strict_parsing=True, keep_blank_values=True, max_num_fields=5)
    q = dict(pairs); need(len(q) == len(pairs) and 'key' in q and set(q) <= {'key','client_id','tab_id','client_data','execution'})
    need(q.get('client_id', 'account-console') == client_id and re.fullmatch(r'[\w-]+\.[\w-]+\.[\w-]+', q['key'], re.ASCII))
    # A routing/same-owner check, NOT token authentication. Only Keycloak may consume
    # its signed expiring action token and attest completion via the real browser.
    payload = q['key'].split('.')[1]; claim = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
    need(claim.get('iss') == ISSUER and claim.get('sub') == subject and claim.get('typ') == 'verify-email' and
         claim.get('eml', claim.get('email')) == recipient)
    return links[0]


def uids(client):
    status, rows = client.uid('search', None, 'ALL')
    need(status == 'OK' and len(rows) == 1 and re.fullmatch(rb'(?:[1-9][0-9]{0,9})?', rows[0]))
    return rows[0]


@contextmanager
def inbox(ca, pin, password, *, mailbox=MAILBOX):
    need(mailbox == MAILBOX or mailbox in WIKI_READERS)
    with _inbox(ca, pin, password, mailbox) as client:
        yield client


@contextmanager
def _inbox(ca, pin, password, mailbox):
    need(mailbox != SENDER and re.fullmatch(r'[a-z][a-z0-9]{2,23}@p0\.home\.arpa', mailbox))
    need(re.fullmatch(rb'[a-f0-9]{64}', pin) and re.fullmatch(rb'[a-f0-9]{64}', password))
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); trust.load_verify_locations(cadata=ca.decode('ascii'))
    need(trust.cert_store_stats() == {'x509': 1, 'crl': 0, 'x509_ca': 1})
    client = imaplib.IMAP4_SSL('mail', 2993, ssl_context=trust, timeout=12)
    try:
        need(hashlib.sha256(client.sock.getpeercert(binary_form=True)).hexdigest().encode() == pin and
             ('DNS','mail') in client.sock.getpeercert().get('subjectAltName', ()))
        need(client.login(mailbox, password.decode('ascii'))[0] == 'OK')
        need(client.select('INBOX', readonly=True)[0] == 'OK' and not uids(client))
        yield client
    finally:
        with suppress(OSError, imaplib.IMAP4.error): client.logout()


def await_link(client, subject, seconds=90, *, recipient=OWNER):
    need(recipient == OWNER or recipient in WIKI_READERS)
    return _await_link(client, seconds, lambda raw: verification_link(raw, subject, recipient=recipient))


def _await_link(client, seconds, parse):
    end = time.monotonic() + seconds
    while not (uid := uids(client)):
        need(time.monotonic() < end); time.sleep(0.5)
    status, rows = client.uid('fetch', uid, '(RFC822.SIZE)')
    need(status == 'OK' and len(rows) == 1)
    size = re.search(rb'\bRFC822.SIZE ([0-9]{1,5})\b', rows[0]); need(size and 0 < int(size[1]) <= LIMIT)
    status, rows = client.uid('fetch', uid, f'(BODY.PEEK[]<0.{LIMIT}>)')
    literals = [r[1] for r in rows if isinstance(r, tuple) and len(r) == 2]
    need(status == 'OK' and len(literals) == 1 and len(literals[0]) == int(size[1]))
    return parse(literals[0])

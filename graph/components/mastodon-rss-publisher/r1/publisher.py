#!/usr/local/bin/python3
"""Private Mastodon RSS controller. Network activity requires a fresh native custody receipt."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import psycopg2
import ssl
import stat
import sys
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener
from xml.etree import ElementTree

ROOT = Path('/var/lib/p0-rss')
INPUT = Path('/run/secrets')
CATALOG = Path(__file__).with_name('feeds.json')
HEARTBEAT = Path('/tmp/p0-rss-heartbeat')
OBSERVER = 'rss_observer'
INTERVAL = 900
MAX_FEED = 1024 * 1024
APP_ID = 0x50305253


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate JSON field')
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def private(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        s = os.fstat(stream.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1
                and not s.st_mode & 0o077 and 0 < s.st_size <= limit, 'unsafe site input')
        value = stream.read(limit + 1)
        require(len(value) == s.st_size, 'site input changed while reading')
        return value


def https_url(url):
    require(isinstance(url, str) and 0 < len(url) <= 2048
            and not re.search(r'[\s\x00-\x1f\x7f\\]', url), 'invalid HTTPS URL')
    parts = urlsplit(url)
    require(parts.scheme == 'https' and parts.hostname and parts.username is None
            and parts.password is None and not parts.fragment, 'expected HTTPS without credentials or fragment')
    return parts


def load_inputs():
    feeds = {item['account']: item for item in decode(CATALOG.read_bytes())}
    require(len(feeds) == 47 and OBSERVER not in feeds, 'wrong sealed feed catalog')
    cfg = decode(private(INPUT / 'p0-rss-config.json', 16384))
    require(set(cfg) == {'schemaVersion', 'origin', 'mode', 'feeds'} and cfg['schemaVersion'] == 1
            and cfg['mode'] in ('disabled', 'private-direct'), 'invalid site configuration')
    origin = https_url(cfg['origin'])
    require(not origin.path and not origin.query and origin.port != 0, 'Mastodon origin must not have a path or query')
    active = cfg['feeds']
    require(isinstance(active, list) and len(active) == len(set(active)) and set(active) <= set(feeds)
            and (not active if cfg['mode'] == 'disabled' else bool(active)), 'invalid explicit feed selection')
    ledger_bytes = private(INPUT / 'p0-rss-tokens.json', 131072)
    ledger = decode(ledger_bytes)
    require(set(ledger) == {'schemaVersion', 'publicationEnabled', 'accounts'} and ledger['schemaVersion'] == 1
            and ledger['publicationEnabled'] is False and len(ledger['accounts']) == 48, 'expected fresh closed-gate custody')
    tokens = {}
    for row in ledger['accounts']:
        require(set(row) == {'account', 'accountId', 'feedId', 'pack', 'token'}, 'invalid custody row')
        name = row['account']
        expected = {'id': 'observer', 'pack': 'observer'} if name == OBSERVER else feeds.get(name)
        require(expected and name not in tokens and expected['id'] == row['feedId'] and expected['pack'] == row['pack']
                and re.fullmatch(r'[1-9][0-9]{0,31}', row['accountId'])
                and re.fullmatch(r'[A-Za-z0-9_.-]{20,256}', row['token']), 'foreign or invalid custody row')
        tokens[name] = row
    require(len({r['accountId'] for r in tokens.values()}) == len({r['token'] for r in tokens.values()}) == 48,
            'non-distinct token custody')
    ca = private(INPUT / 'p0-rss-ca.pem', 131072)
    key = digest(json.dumps([cfg['origin'], digest(ca), digest(ledger_bytes), digest(CATALOG.read_bytes())]).encode())
    return cfg, feeds, tokens, ssl.create_default_context(cadata=ca.decode()), key


def database(initialize=False):
    s = ROOT.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700,
            'expected publisher-owned 0700 state volume')
    db = psycopg2.connect(host='postgres', dbname='rss', user='rss', connect_timeout=5,
                           sslmode='verify-full', sslrootcert='/run/secrets/postgres-ca.pem',
                           options='-c synchronous_commit=on -c statement_timeout=10000')
    try:
        db.autocommit = True  # No transaction across HTTP calls. `with db` explicitly starts one.
        with db.cursor() as cur:
            cur.execute('SELECT pg_try_advisory_lock(%s)', (APP_ID,))
            require(cur.fetchone() == (True,), 'publisher already active')
            cur.execute('SELECT EXISTS(SELECT FROM custody) OR EXISTS(SELECT FROM baseline) '
                        'OR EXISTS(SELECT FROM seen) OR EXISTS(SELECT FROM delivery)')
            if initialize:
                require(cur.fetchone() == (False,), 'publisher state is not fresh')
        return db
    except BaseException:
        db.close()
        raise


def one(db, sql, args=()):
    with db.cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def held(db):
    return one(db, 'SELECT 1 FROM delivery WHERE remote_id IS NULL LIMIT 1') is not None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, context, limit, token=None, form=None, key=None):
    https_url(url)
    headers = {'User-Agent': 'P0-Private-RSS/1'}
    if token is not None:
        headers.update(Authorization='Bearer ' + token, Accept='application/json')
    if key is not None:
        headers['Idempotency-Key'] = key
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))
    with opener.open(Request(url, headers=headers, data=None if form is None else urlencode(form).encode()),
                     timeout=8) as reply:
        require(reply.status in (200, 201) and not reply.headers.get('Content-Encoding'), 'unexpected HTTP response')
        data = reply.read(limit + 1)
        require(0 < len(data) <= limit, 'HTTP response exceeded bounds or was empty')
        return data


def enroll(db, cfg, tokens, ctx, key):
    require(cfg['mode'] == 'disabled', 'enroll only with publication disabled')
    existing = one(db, 'SELECT fingerprint FROM custody WHERE slot=1')
    require(existing in (None, (key,)), 'custody changed; never replace an enrolled ledger')
    for name, row in sorted(tokens.items()):
        obj = decode(request(cfg['origin'] + '/api/v1/accounts/verify_credentials', ctx, 131072, row['token']))
        require(obj.get('acct') == name and obj.get('id') == row['accountId'], 'native Mastodon identity mismatch')
        if name == OBSERVER:
            require(obj.get('bot') is False and obj.get('following_count', 0) >= 47, 'observer lacks expected profile')
        else:
            require(obj.get('bot') is True and obj.get('locked') is True, 'publisher token is not a locked bot')
    if existing is None:
        with db, db.cursor() as cur:
            cur.execute('INSERT INTO custody VALUES (1, %s)', (key,))
    print('RSS enrollment: verified 47 distinct bots and one distinct observer', flush=True)


def feed_entries(data):
    # Decode first to prevent alternate encodings from hiding DTD declarations.
    text = data.decode('utf-8-sig')
    require('<!DOCTYPE' not in text.upper() and '<!ENTITY' not in text.upper() and '\0' not in text,
            'feed contains forbidden XML declarations')
    root = ElementTree.fromstring(text)
    ns = '{http://www.w3.org/2005/Atom}'
    if root.tag == 'rss':
        entries, prefix, ident = root.findall('./channel/item'), '', 'guid'
    elif root.tag == ns + 'feed':
        entries, prefix, ident = root.findall(ns + 'entry'), ns, 'id'
    else:
        raise Refused('unsupported feed root')
    require(0 < len(entries) <= 1000, 'feed contains no usable entry set or exceeds its bound')
    items = {}
    for entry in entries:
        title = ' '.join((entry.findtext(prefix + 'title') or '').split())
        if prefix:
            link = next((el.get('href') for el in entry.findall(prefix + 'link')
                         if el.get('rel', 'alternate') == 'alternate' and el.get('href')), None)
        else:
            link = entry.findtext('link')
        try:
            https_url(link)
        except (Refused, ValueError):
            continue
        item_id = (entry.findtext(prefix + ident) or link).strip() or link
        # Do not turn untrusted feed text into additional Mastodon mentions.
        title = title.replace('@', '＠')
        if title and len(link) <= 240 and '@' not in link:
            items.setdefault(digest(item_id.encode()), (title[:200], link))
    require(items, 'no valid feed entries')
    return items


def stage(db, account, items):
    """Commit the seen window and a held intent BEFORE any status request."""
    with db, db.cursor() as cur:
        if held(db):
            raise Refused('an uncertain delivery is held; no further publication')
        previous = one(db, 'SELECT 1 FROM baseline WHERE account=%s', (account,))
        ordered = list(items)
        cur.execute('SELECT item FROM seen WHERE account=%s AND item=ANY(%s)', (account, ordered))
        known = {row[0] for row in cur}
        cur.execute('INSERT INTO seen SELECT %s, unnest(%s::text[]) ON CONFLICT DO NOTHING', (account, ordered))
        cur.execute('INSERT INTO baseline VALUES (%s) ON CONFLICT DO NOTHING', (account,))
        # If the window rolls over without overlap, rebaseline silently; do not backfill old items.
        if not previous or not known or ordered[0] in known:
            return None
        item = ordered[0]
        key = digest(('p0-rss-v1\0' + account + '\0' + item).encode())
        cur.execute('INSERT INTO delivery VALUES (%s, %s, %s, NULL)', (account, item, key))
        return item, key


def publish(db, origin, ctx, account, token, items):
    staged = stage(db, account, items)
    if staged is None:
        return
    item, key = staged
    title, link = items[item]
    form = {'status': f'@{OBSERVER} {title}\n{link}', 'visibility': 'direct', 'language': 'en'}
    # Any exception leaves the delivery held. An idempotency key alone cannot safely replay after expiry.
    ack = decode(request(origin + '/api/v1/statuses', ctx, 131072, token['token'], form, key))
    remote = ack.get('id')
    require(isinstance(remote, str) and re.fullmatch(r'[1-9][0-9]{0,31}', remote)
            and ack.get('visibility') == 'direct' and ack.get('account', {}).get('id') == token['accountId'],
            'unconfirmed native Mastodon acknowledgement')
    with db, db.cursor() as cur:
        cur.execute('UPDATE delivery SET remote_id=%s WHERE account=%s AND item=%s AND remote_id IS NULL',
                    (remote, account, item))
        require(cur.rowcount == 1, 'missing held intent')


def serve(db, cfg, feeds, tokens, ctx, key, force_disabled):
    require(one(db, 'SELECT fingerprint FROM custody WHERE slot=1') == (key,),
            'missing or changed enrollment receipt')
    require(not force_disabled or cfg['mode'] == 'disabled', 'restore requires a closed gate')
    next_poll = 0
    public_ca = ssl.create_default_context() if cfg['mode'] == 'private-direct' else None
    while True:
        HEARTBEAT.touch()
        if public_ca and time.monotonic() >= next_poll:
            if held(db):
                print('RSS delivery held; operator review required', file=sys.stderr, flush=True)
            else:
                for account in cfg['feeds']:
                    HEARTBEAT.touch()
                    try:
                        items = feed_entries(request(feeds[account]['url'], public_ca, MAX_FEED))
                        publish(db, cfg['origin'], ctx, account, tokens[account], items)
                    except (ValueError, ElementTree.ParseError, OSError) as exc:
                        # URLs, responses, status text and credentials must never reach logs.
                        print(f'RSS tick refused for {account}: {type(exc).__name__}', file=sys.stderr, flush=True)
                        if held(db):
                            break
            next_poll = time.monotonic() + INTERVAL
        time.sleep(3)


def main(argv):
    os.umask(0o077)
    if argv == ['health']:
        require(0 <= time.time() - HEARTBEAT.stat().st_mtime < 40, 'stale publisher heartbeat')
        return
    require(len(argv) == 1 and argv[0] in ('init', 'enroll', 'serve', 'serve-disabled'), 'unknown publisher operation')
    op = argv[0]
    require(ROOT.is_dir() and not ROOT.is_symlink(), 'state volume missing')
    lock_fd = os.open(ROOT / '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, 'wb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with contextlib.closing(database(initialize=op == 'init')) as db:
            if op == 'enroll':
                cfg, _, tokens, ctx, key = load_inputs()
                enroll(db, cfg, tokens, ctx, key)
            elif op != 'init':
                serve(db, *load_inputs(), force_disabled=op == 'serve-disabled')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        main(sys.argv[1:])
    except Exception as error:
        # Never serialize exception strings from HTTP, JSON or PostgreSQL.
        print(f'RSS operation refused: {type(error).__name__}', file=sys.stderr, flush=True)
        sys.exit(1)

"""Run inside the acquired publisher image on an offline canonical VM.

The HTTPS fixture verifies the actual HTTP wire; it is not a Mastodon instance.
"""
import contextlib
import http.server
import json
import os
from pathlib import Path
import runpy
import secrets
import ssl
import subprocess
import sys
import threading
from urllib.parse import parse_qs

P = Path('/usr/local/libexec/p0-rss/publisher.py')
p = runpy.run_path(str(P))
os.umask(0o077)
site = Path('/run/secrets')
cert, keyfile = Path('/proof/tls.pem'), Path('/proof/tls.key')
feeds = json.loads(p['CATALOG'].read_bytes())
accounts = [{'account': f['account'], 'accountId': str(i), 'feedId': f['id'], 'pack': f['pack'],
             'token': secrets.token_hex(32)} for i, f in enumerate(feeds, 1)]
accounts.append({'account': 'rss_observer', 'accountId': '48', 'feedId': 'observer', 'pack': 'observer',
                 'token': secrets.token_hex(32)})
by_token = {row['token']: row for row in accounts}
observed = []
accepted = []


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, obj, status=200):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode())

    def do_GET(self):
        assert self.path == '/api/v1/accounts/verify_credentials'
        row = by_token[self.headers['Authorization'].removeprefix('Bearer ')]
        observer = row['account'] == 'rss_observer'
        observed.append(row['account'])
        self.answer({'acct': row['account'], 'id': row['accountId'], 'bot': not observer,
                     'locked': not observer, 'following_count': 47 if observer else 0})

    def do_POST(self):
        assert self.path == '/api/v1/statuses'
        row = by_token[self.headers['Authorization'].removeprefix('Bearer ')]
        data = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        assert data['visibility'] == ['direct'] and data['status'][0].startswith('@rss_observer ')
        message = data['status'][0]
        assert message.count('@') == 1
        # Independent read-only witness, never a second publisher / advisory lock.
        with contextlib.closing(p['psycopg2'].connect(options='-c default_transaction_read_only=on',connect_timeout=5)) as db:
            record = p['one'](db, 'SELECT remote_id FROM delivery WHERE key = %s', (self.headers['Idempotency-Key'],))
            assert record == (None,), 'POST preceded durable intent'
        accepted.append(self.headers['Idempotency-Key'])
        observed.append('post:' + row['account'])
        if 'lost acknowledgement' not in message:
            self.answer({'id': '200', 'visibility': 'direct', 'account': {'id': row['accountId']}})


with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, keyfile)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f'https://localhost:{server.server_port}'
    (site / 'p0-rss-ca.pem').write_bytes(cert.read_bytes())
    cfg = {'schemaVersion': 1, 'origin': origin, 'mode': 'disabled', 'feeds': []}
    (site / 'p0-rss-config.json').write_text(json.dumps(cfg))
    (site / 'p0-rss-tokens.json').write_text(json.dumps({'schemaVersion': 1, 'publicationEnabled': False, 'accounts': accounts}))

    linked = os.environ.get('P0_LINKED_RSS') == 'yes'

    def cli(op):
        return subprocess.run([sys.executable, '-I', str(P), op], timeout=None if linked else 25, check=True)

    cli('init')
    cli('init')
    cli('enroll')
    cli('enroll')
    assert len(observed) == 96 and len(set(observed)) == 48

    def window(rows):
        body = ''.join(f'<item><title>{title}</title><link>https://feeds.example.invalid/{n}</link><guid>{n}</guid></item>'
                       for n, title in rows)
        return p['feed_entries'](f'<rss version="2.0"><channel>{body}</channel></rss>'.encode())

    row = accounts[0]
    _, _, _, context, _ = p['load_inputs']()
    with contextlib.closing(p['database']()) as db:
        def tick(rows):
            p['publish'](db, origin, context, row['account'], row, window(rows))
        old = [(1, 'baseline')]
        new = [(2, 'new title @remote'), *old]
        lost = [(3, 'lost acknowledgement'), *new]
        tick(old)
        assert len(observed) == 96
        tick(new)
        tick(new)
        assert len(observed) == 97 and p['one'](db, 'SELECT remote_id FROM delivery') == ('200',)
        try:
            tick(lost)
        except OSError:
            pass
        else:
            raise AssertionError('expected lost acknowledgement')
        assert len(observed) == 98 and p['one'](db, 'SELECT count(*) FROM delivery WHERE remote_id IS NULL') == (1,)
    with contextlib.closing(p['database']()) as reopened:
        try:
            p['publish'](reopened, origin, context, row['account'], row, window(lost))
        except p['Refused']:
            pass
        else:
            raise AssertionError('held delivery was not fenced after reopening')
        # Reconcile the held intent with the receiver without clearing it or
        # issuing another POST. Reopening must retain the first receipt too.
        assert len(accepted) == len(set(accepted)) == 2
        assert p['one'](reopened, 'SELECT key FROM delivery WHERE remote_id IS NULL') == (accepted[1],)
        assert p['one'](reopened, 'SELECT key FROM delivery WHERE remote_id = %s', ('200',)) == (accepted[0],)
    with subprocess.Popen([sys.executable, '-I', str(P), 'serve-disabled']) as process:
        try:
            for _ in (iter(int, 1) if linked else range(30)):
                if process.poll() is not None:
                    raise RuntimeError('publisher exited before health observation')
                if p['HEARTBEAT'].exists():
                    break
                threading.Event().wait(0.1)
            cli('health')
            assert len(observed) == 98
        finally:
            process.terminate()
            assert process.wait(timeout=5) == 0
    server.shutdown()
print('PASS: real TLS client / fixture API, 48-identity readback, closed gate, durable intent, direct-only, lost-ACK fence')

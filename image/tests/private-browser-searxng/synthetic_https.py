"""Local TLS/SQLite fixture; NOT Caddy, oauth2-proxy, Keycloak or SearXNG evidence."""
import base64
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import ssl
import subprocess
import sys
from urllib.parse import parse_qs, urlencode, urlsplit

EDGE = 'keycloak-auth.p0.home.arpa'
APP = 'websearch.p0.home.arpa'
AUTH = 'auth.p0.home.arpa'
ISSUER = 'https://' + AUTH + '/realms/p0v3'
OIDC = ISSUER + '/protocol/openid-connect/'
ACCOUNT = ISSUER + '/account/'
CALLBACK = 'https://' + EDGE + '/oauth2/callback'
HOME = 'https://' + APP + '/'
SUB = '01234567-89ab-4def-8123-456789abcdef'
SEED = 'JBSWY3DPEHPK3PXP'
PASSWORD = 'a' * 64
BEARER = 'synthetic.bearer.packet'
ACCOUNT_VERIFIER = 'v' * 64
ACCOUNT_CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(ACCOUNT_VERIFIER.encode()).digest()).decode().rstrip('=')


def command(*argv):
    return subprocess.check_output(argv, stderr=subprocess.DEVNULL)


def certificates(root):
    pins, contexts = {}, {}
    for name in ('identity', 'caddy'):
        command('openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                '-subj', f'/CN=Synthetic {name}', '-keyout', root / f'{name}.key', '-out', root / f'{name}.pem',
                '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    for host, ca in ((AUTH, 'identity'), (EDGE, 'caddy'), (APP, 'caddy')):
        prefix = root / host
        cert, key, csr, ext = [prefix.with_name(host + suffix) for suffix in ('.pem', '.key', '.csr', '.ext')]
        command('openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN={host}', '-keyout', key, '-out', csr)
        ext.write_text(f'subjectAltName=DNS:{host}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n')
        command('openssl', 'x509', '-req', '-days', '2', '-in', csr, '-CA', root / f'{ca}.pem', '-CAkey',
                root / f'{ca}.key', '-CAcreateserial', '-out', cert, '-extfile', ext)
        pins[host] = {'authority': ca, 'caSha256': hashlib.sha256((root / f'{ca}.pem').read_bytes()).hexdigest(),
                     'leafDerSha256': hashlib.sha256(command('openssl', 'x509', '-in', cert, '-outform', 'DER')).hexdigest()}
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        contexts[host] = ctx
    def sni(sock, host, _):
        if host not in contexts:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        sock.context = contexts[host]
    contexts[AUTH].set_servername_callback(sni)
    return pins, contexts[AUTH]


def serve(ctx, db, helper):
    events, errors = [], []
    fault = ['']
    class Server(BaseHTTPRequestHandler):
        def log_message(self, *_): pass

        def send(self, status=200, body='', location=None, cookies=(), mime='text/html'):
            if isinstance(body, dict):
                body, mime = json.dumps(body), 'application/json'
            if isinstance(body, str):
                body = body.encode()
            self.send_response(status)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
            if location:
                self.send_header('Location', location)
            for cookie in cookies:
                self.send_header('Set-Cookie', cookie)
            self.end_headers()
            self.wfile.write(body)

        def redirect(self, location, cookies=(), status=302): self.send(status, location=location, cookies=cookies)

        def oauth(self, client, target, state):
            return OIDC + 'auth?' + urlencode({'client_id': client, 'redirect_uri': target, 'response_type': 'code',
                      'code_challenge_method': 'S256', 'code_challenge': ACCOUNT_CHALLENGE if client == 'account-console' else 'X' * (42 if fault[0] == 'bad-pkce' else 43),
                      'scope': 'openid profile email groups' if client == 'p0v3-edge' and fault[0] != 'bad-scope' else 'openid', 'state': state})

        def form(self, otp):
            action = '/realms/p0v3/login-actions/authenticate?' + urlencode({'session_code': 'secret',
                     'execution': 'otp' if otp else 'password', 'client_id': 'p0v3-edge', 'tab_id': 'synthetic'})
            if fault[0] == 'foreign-form' and not otp:
                action = HOME + 'search'
            fields = '<input name="otp">' if otp else '<input name="username"><input name="password" type="password">'
            self.send(body='<form id="%s" method="post" action="%s">%s<input type="submit"></form>' % (
                      'kc-otp-login-form' if otp else 'kc-form-login', html.escape(action), fields))

        def handle_path(self):
            host = self.headers['Host']
            path = urlsplit(self.path).path
            q = parse_qs(self.path.partition('?')[2]) if self.command == 'GET' else parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
            cookie = self.headers.get('Cookie', '')
            bearer = self.headers.get('Authorization')
            events.append((host, path, self.command, bool(bearer), bool(self.headers.get('Referer'))))
            if host == APP:
                leaking = fault[0] == 'anonymous-leak' and path == '/search' and self.command == 'GET' and q == {'q': ['otter']}
                if '_edge=1' not in cookie and not leaking:
                    entry = 'https://' + APP + self.path
                    return self.redirect('https://' + EDGE + '/oauth2/start?' + urlencode({'rd': entry}))
                if path == '/':
                    if fault[0] == 'app-unavailable': return self.send(502)
                    if fault[0] == 'app-forbidden': return self.send(403)
                    return self.send(body='<form method="post" action="/search"><input name="q"><button>Search</button></form>')
                if path == '/search' and q.get('q') == ['otter']:
                    if q.get('format') == ['csv']:
                        return self.send(200 if fault[0] == 'csv' or (fault[0] == 'csv-post' and self.command == 'POST') else 403,
                                         'Forbidden')  # synthetic refusal, not upstream provenance
                    with sqlite3.connect(db) as conn:
                        rows = conn.execute('select title,url from documents where documents match ?', ('otter',)).fetchall()
                    return self.send(body=''.join('<article><h3><a href="%s">%s</a></h3></article>' % (html.escape(u), html.escape(t)) for t, u in rows))
            if host == EDGE:
                if path == '/oauth2/start':
                    entry = q['rd'][0]
                    dest = CALLBACK if fault[0] != 'foreign-callback' else HOME + 'oauth2/callback'
                    return self.redirect(self.oauth('p0v3-edge', dest, 'synthetic:' + entry))
                if path == '/oauth2/callback' and q.get('code') == ['gateway.code']:
                    if fault[0] == 'callback-500': return self.send(500, '<p>Unavailable</p>')
                    if fault[0] == 'callback-403': return self.send(403)
                    return self.redirect(q['state'][0].split(':', 1)[1],
                              ('_edge=1; Domain=.p0.home.arpa; Secure; HttpOnly; Path=/; SameSite=Lax',))
            if host == AUTH:
                if path.endswith('/.well-known/openid-configuration'):
                    return self.send(body={'issuer': ISSUER, 'authorization_endpoint': OIDC+'auth',
                                           'token_endpoint': OIDC+'token', 'userinfo_endpoint': OIDC+'userinfo'})
                if path.endswith('/userinfo'):
                    return self.send(body={'sub': SUB if fault[0] != 'wrong-subject' else 'unexpected',
                                           'email': 'labowner@p0.invalid', 'preferred_username':'labowner'}) if bearer == 'Bearer ' + BEARER else self.send(401)
                if path.endswith('/auth'):
                    if q['client_id'] == ['account-console'] and '_sso=1' in cookie:
                        return self.redirect(ACCOUNT + '?' + urlencode({'code':'account.code', 'iss':ISSUER,
                                'state':'wrong' if fault[0]=='account-state' else 'accountState'}))
                    return self.form(False)
                if path.endswith('/login-actions/authenticate') and self.command == 'POST':
                    if q.get('username') == ['labowner'] and q.get('password') == [PASSWORD]:
                        if fault[0] == 'post-redirect':
                            return self.redirect(HOME + 'search', status=307)
                        return self.form(True)
                    if q.get('otp') == [helper.totp(SEED, 'sha256')]:
                        if fault[0] == 'otp-rejected': return self.form(True)
                        state = 'wrong:' if fault[0] == 'wrong-state' else 'synthetic:'
                        return self.redirect(CALLBACK + '?' + urlencode({'state': state + HOME, 'code': 'gateway.code', 'iss': ISSUER}),
                                             ('_sso=1; Secure; HttpOnly; Path=/',))
                if path.endswith('/account/'):
                    url = self.oauth('account-console', ACCOUNT, 'accountState')
                    tok = urlencode({'client_id': 'account-console', 'grant_type': 'authorization_code',
                                     'redirect_uri': ACCOUNT, 'code': 'account.code',
                                     'code_verifier':'w' * 64 if fault[0]=='account-verifier' else ACCOUNT_VERIFIER})
                    return self.send(body=f'''<script>
if (new URL(location).searchParams.has('code')) {{history.replaceState(null,'',{json.dumps(ACCOUNT)});
fetch({json.dumps(OIDC + 'token')}, {{method:'POST', headers:{{'Content-Type':'application/x-www-form-urlencoded'}}, body:{json.dumps(tok)}}});}}
else location.href={json.dumps(url)};
</script>''')
                if path.endswith('/token') and q.get('code') == ['account.code'] and '_sso=1' in cookie:
                    return self.send(body={'token_type': 'Bearer', 'access_token': BEARER})
            self.send(404)
        do_GET = handle_path
        do_POST = handle_path
    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            if not isinstance(sys.exception(), (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError)):
                errors.append('fixture handler failed')

    server = QuietServer(('127.0.0.1', 443), Server)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server, events, fault, errors

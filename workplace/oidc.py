"""Native browser authorization-code flow for a Worklane SSH admission client."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import ssl
import time
from urllib.parse import urlencode, parse_qs, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def oidc_json(url, cafile, form=None):
    if urlsplit(url).scheme != 'https':
        raise ValueError('HTTPS required')
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=cafile)))
    post = urlencode(form).encode() if form else None
    with opener.open(Request(url, data=post, headers={'Accept':'application/json'}), timeout=15) as r:
        if r.status != 200 or r.headers.get_content_type() != 'application/json':
            raise ValueError('unexpected issuer response')
        raw = r.read(131073)
        if len(raw) > 131072:
            raise ValueError('issuer response too large')
        return json.loads(raw)


def login(issuer, client, acr, nonce, open_browser, *, cafile=None, port=17842, cancelled=lambda: False):
    """Return a short-lived ID proof to the admission caller only; never log or store it."""
    parts = urlsplit(issuer)
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.query or parts.fragment
            or issuer.endswith('/') or acr in ('0','1','')):
        raise ValueError('invalid issuer or assurance')
    authority = f'127.0.0.1:{port}'
    callback = f'http://{authority}/workplace/callback'
    endpoint = issuer + '/protocol/openid-connect/'
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    fields = dict(client_id=client, redirect_uri=callback, scope='openid', response_type='code',
                  prompt='login', max_age='0', acr_values=acr, code_challenge_method='S256',
                  code_challenge=digest, nonce=nonce, state=state)
    result = []

    class Callback(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(3)

        def log_message(self, *args):
            pass

        def do_GET(self):
            route = urlsplit(self.path)
            params = parse_qs(route.query, keep_blank_values=True)
            valid = (self.headers.get('Host') == authority and not route.netloc and not route.scheme
                     and route.path == '/workplace/callback' and params.get('state') == [state]
                     and params.get('iss') == [issuer] and not result and 'error' not in params
                     and len(params.get('code', [])) == 1 and 0 < len(params['code'][0]) < 2048)
            if valid:
                result.append(params['code'][0])
            self.send_response(200 if valid else 400)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Type','text/plain')
            self.end_headers()
            self.wfile.write(b'Continue in your terminal.' if valid else b'Invalid sign-in response.')

    with HTTPServer(('127.0.0.1',port),Callback) as server:
        server.timeout = 1
        deadline = time.monotonic()+150
        open_browser(endpoint + 'auth?' + urlencode(fields))
        while not result and time.monotonic() < deadline and not cancelled():
            server.handle_request()
    if not result:
        raise TimeoutError('issuer did not return a bound code')
    return oidc_json(endpoint+'token', cafile, dict(client_id=client, code=result[0], redirect_uri=callback,
                     grant_type='authorization_code', code_verifier=verifier))['id_token']

"""SSO-only Frappe integration for the commissioned private Desk. No signup or account linking."""
import base64
import hashlib
import hmac
import json
import re
import secrets
from pathlib import Path

import frappe
import jwt
import requests
from cryptography.fernet import Fernet
from oauthlib.oauth2 import WebApplicationClient

ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
PROTOCOL = ISSUER + '/protocol/openid-connect'
CLIENT = 'erp-desk'
CALLBACK = 'https://erp.p0.home.arpa/api/method/frappe.integrations.p0_desk.finish'
COOKIE = '__Host-p0-desk-flow'
CA = '/run/secrets/identity-ca.pem'
CONFIG = Path('/run/secrets/erp-oidc.json')
LINKS = Path('/home/frappe/frappe-bench/config/p0-desk-links.json')
SUBJECT = re.compile(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}')


def require(ok):
    if not ok:
        raise ValueError('Desk sign-in refused')


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def flow_key(conf):
    return Fernet(base64.urlsafe_b64encode(bytes.fromhex(conf['flowKey'])))


def edge_subject():
    # The edge removes caller-supplied identities before its group/subject check.
    # This header alone can never establish a session: finish also verifies the app ID token.
    sub = frappe.get_request_header('X-Webservices-SSO-Subject') or ''
    require(SUBJECT.fullmatch(sub))
    return sub


def redirect(location):
    frappe.local.response.update(type='redirect', location=location)


def refused():
    # Do not serialize exceptions, query parameters, token responses or the native binding.
    frappe.local.response['http_status_code'] = 403
    return 'Desk sign-in refused'


def guest():
    require(frappe.session.user == 'Guest' and frappe.local.site == 'erp.private.invalid')
    require(str(frappe.get_system_settings('disable_user_pass_login')) == '1')
    require(str(frappe.get_system_settings('enable_two_factor_auth')) not in ('1', 'True'))


@frappe.whitelist(allow_guest=True, methods=['GET'])
def begin():
    try:
        guest()
        conf = json.loads(CONFIG.read_text())
        subject = edge_subject()
        state, nonce, verifier = (secrets.token_urlsafe(48) for _ in range(3))
        # Frappe percent-quotes cookie values. Store only the unpadded base64url alphabet;
        # restore Fernet's padding locally rather than relying on browser percent decoding.
        value = flow_key(conf).encrypt(json.dumps([state, nonce, verifier, subject]).encode()).decode('ascii').rstrip('=')
        url = WebApplicationClient(CLIENT).prepare_request_uri(PROTOCOL + '/auth', redirect_uri=CALLBACK,
            scope=['openid'], state=state, nonce=nonce, code_challenge=b64url(hashlib.sha256(verifier.encode()).digest()),
            code_challenge_method='S256')
        frappe.local.cookie_manager.set_cookie(COOKIE, value, secure=True, httponly=True, samesite='Lax', max_age=300)
        redirect(url)
    except Exception:
        return refused()


def verified_subject(code, verifier, nonce, secret):
    # Only fixed private endpoints; ignore proxy environment, do not follow redirects.
    client = WebApplicationClient(CLIENT)
    body = client.prepare_request_body(code=code, redirect_uri=CALLBACK, code_verifier=verifier, include_client_id=False)
    with requests.Session() as s:
        s.trust_env = False
        r = s.post(PROTOCOL + '/token', data=body, headers={'Content-Type':'application/x-www-form-urlencoded'},
                   auth=(CLIENT, secret), verify=CA, allow_redirects=False, timeout=8)
        require(r.status_code == 200)
        token = client.parse_request_body_response(r.text)['id_token']
        header = jwt.get_unverified_header(token)
        require(header.get('alg') == 'RS256' and isinstance(header.get('kid'), str) and header['kid'])
        keys = s.get(PROTOCOL + '/certs', verify=CA, allow_redirects=False, timeout=8)
        require(keys.status_code == 200)
        candidates = [k for k in keys.json()['keys'] if k.get('kid') == header['kid'] and k.get('use') == 'sig'
                      and k.get('kty') == 'RSA' and k.get('alg') == 'RS256']
        require(len(candidates) == 1)
        claims = jwt.decode(token, jwt.PyJWK.from_dict(candidates[0]).key, algorithms=['RS256'], issuer=ISSUER,
                            audience=CLIENT, options={'require':['iss','sub','aud','exp','iat','nonce','azp']})
    require(claims['azp'] == CLIENT and SUBJECT.fullmatch(claims['sub']) and hmac.compare_digest(claims['nonce'], nonce))
    return claims['sub']


@frappe.whitelist(allow_guest=True, methods=['GET'])
def finish(code=None, state=None):
    # __Host- cookies must be cleared with Secure and Path=/, too.
    value = frappe.local.request.cookies.get(COOKIE, '')
    frappe.local.cookie_manager.set_cookie(COOKIE, '', secure=True, httponly=True, samesite='Lax', max_age=0)
    try:
        guest()
        args = frappe.local.request.args
        require(len(args.getlist('state')) == len(args.getlist('code')) == 1 and isinstance(code,str) and 0 < len(code) <= 2048)
        conf = json.loads(CONFIG.read_text())
        require(re.fullmatch(r'[a-zA-Z0-9_-]{1,2048}', value))
        padded = value + '=' * (-len(value) % 4)
        expected, nonce, verifier, initial_sub = json.loads(flow_key(conf).decrypt(padded.encode('ascii'), ttl=300))
        require(isinstance(state,str) and hmac.compare_digest(expected,state) and edge_subject() == initial_sub)
        sub = verified_subject(code,verifier,nonce,conf['clientSecret'])
        require(sub == initial_sub)
        links = json.loads(LINKS.read_text())
        require(links['issuer'] == ISSUER)
        linked = links['users'][sub]
        # Native User.name happens to be an email address. It and the creation stamp come exclusively
        # from the original local enrollment, never from email/username claims or a browser parameter.
        u = frappe.db.get_value('User', linked['name'], ['name','creation','enabled','user_type'], as_dict=True)
        require(u and u.enabled and u.user_type == 'System User' and u.name not in ('Guest','Administrator') and
                str(u.creation) == linked['creation'] and 'System Manager' not in frappe.get_roles(u.name))
    except Exception:
        return refused()
    # Use Frappe's real login hooks, restrictions, session store and cookies. No tokens are returned to Desk.
    frappe.local.login_manager.login_as(u.name)
    redirect('/app')

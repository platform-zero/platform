"""Generated Hub relying party only; workers continue using Hub's own OAuth."""
import asyncio
import hashlib
import json
import re
import secrets
import ssl
import sys
import time
import urllib.request
from urllib.parse import urlsplit
from pathlib import Path

sys.path.insert(0, '/opt/p0/hub/pyjwt-2.15.1-py3-none-any.whl')
import jwt
from oauthlib.oauth2 import WebApplicationClient
from jupyterhub.auth import Authenticator
from jupyterhub.handlers.base import BaseHandler
from jupyterhub.log import log_request as hub_log_request
from tornado.web import HTTPError

ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
PROTOCOL = ISSUER + '/protocol/openid-connect/'
ORIGIN = 'https://notebooks.p0.home.arpa'
CLIENT = 'notebooks-hub'
CALLBACK = '/hub/p0-oidc/callback'
COOKIE = '__Host-p0-hub-oidc'
HANDLE = re.compile('[A-Za-z0-9_-]{43}')
SUB = re.compile('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}')
FLOWS = {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def tls_json(opener, path, payload=None, limit=65536):
    req = urllib.request.Request(PROTOCOL+path, data=payload,
        headers={'Content-Type':'application/x-www-form-urlencoded'} if payload else {})
    with opener.open(req, timeout=10) as resp:
        data = resp.read(limit+1)
        if resp.status != 200 or len(data) > limit:
            raise ValueError('invalid issuer response')
        return data


def exchange(code, verifier, nonce, secret):
    context = ssl.create_default_context(cafile='/run/secrets/identity-ca.pem')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect())
    cli = WebApplicationClient(CLIENT)
    body = cli.prepare_request_body(code, redirect_uri=ORIGIN+CALLBACK,
        client_secret=secret, code_verifier=verifier).encode('ascii')
    token = cli.parse_request_body_response(tls_json(opener, 'token', body).decode())['id_token']
    if not isinstance(token,str) or len(token)>8192:
        raise ValueError('invalid issuer token')
    header = jwt.get_unverified_header(token)
    keys = json.loads(tls_json(opener,'certs'))['keys']
    selected = [k for k in keys if k.get('kty')=='RSA' and k.get('alg')=='RS256' and k.get('use')=='sig' and k.get('kid')==header.get('kid')]
    if header.get('alg')!='RS256' or not header.get('kid') or len(selected)!=1:
        raise ValueError('invalid issuer signing key')
    claims = jwt.decode(token,jwt.PyJWK.from_dict(selected[0]).key,algorithms=['RS256'],
        issuer=ISSUER,audience=CLIENT,options={'require':['iss','aud','sub','exp','iat','nonce','azp'],'strict_aud':True})
    if claims['azp']!=CLIENT or claims['nonce']!=nonce or not SUB.fullmatch(claims['sub']):
        raise ValueError('invalid issuer identity')
    return claims['sub']


class Login(BaseHandler):
    async def get(self):
        self.set_header('Cache-Control','no-store')
        self.set_header('Referrer-Policy','no-referrer')
        now=time.monotonic()
        for key in list(FLOWS):
            if FLOWS[key][0]<=now: FLOWS.pop(key)
        if len(FLOWS)>=128:
            raise HTTPError(429)
        state, verifier, nonce, handle=(secrets.token_urlsafe(32) for _ in range(4))
        FLOWS[state]=(now+180,verifier,nonce,handle)
        self.set_cookie(COOKIE,handle,path='/',secure=True,httponly=True,samesite='Lax',max_age=180)
        url=WebApplicationClient(CLIENT).prepare_request_uri(PROTOCOL+'auth', redirect_uri=ORIGIN+CALLBACK,
            scope=['openid'], state=state, nonce=nonce, code_verifier=verifier,
            code_challenge_method='S256', code_challenge=WebApplicationClient(CLIENT).create_code_challenge(verifier,'S256'))
        self.redirect(url)


class Callback(BaseHandler):
    async def get(self):
        self.set_header('Cache-Control','no-store')
        self.set_header('Referrer-Policy','no-referrer')
        handle=self.get_cookie(COOKIE) or ''
        states=self.get_arguments('state'); codes=self.get_arguments('code')
        if not HANDLE.fullmatch(handle) or len(states)!=1 or not HANDLE.fullmatch(states[0]) or len(codes)!=1 or not re.fullmatch('[A-Za-z0-9._~-]{1,1024}',codes[0]):
            raise HTTPError(403)
        record=FLOWS.get(states[0])
        if record is None or record[0]<=time.monotonic() or not secrets.compare_digest(record[3],handle):
            raise HTTPError(403)
        del FLOWS[states[0]]
        self.clear_cookie(COOKIE,path='/',secure=True,httponly=True,samesite='Lax')
        try:
            sub=await asyncio.to_thread(exchange,codes[0],record[1],record[2],self.authenticator.client_secret)
        except Exception:
            # Neither library exception details nor query parameters belong in Hub logs.
            raise HTTPError(403) from None
        self.verified_name=self.authenticator.subjects.get(sub)
        if not self.verified_name or await self.login_user() is None:
            raise HTTPError(403)
        self.redirect('/hub/home')


class HubOidcAuthenticator(Authenticator):
    def login_url(self, base_url):
        return base_url.rstrip('/')+'/p0-oidc/login'

    def get_handlers(self, app):
        return [(r'/p0-oidc/login',Login),(r'/p0-oidc/callback',Callback)]

    async def authenticate(self, handler, data):
        if isinstance(handler,Callback) and getattr(handler,'verified_name',None):
            return handler.verified_name
        return None


def log_request(handler):
    if urlsplit(handler.request.uri).path == CALLBACK:
        return
    hub_log_request(handler)


SEPARATE_NOTEBOOK = False


def configure_oidc(c, settings):
    binding=settings['hubOidc']; people=binding['subjects']
    if set(binding)=={'secret','subjects','profile'} and binding['profile']=='operator-one-notebook-v1' and SEPARATE_NOTEBOOK:
        approved={'p0-notebook-owner'}
        worker_hosts={'p0-notebook-owner':'notelab'}
    elif set(binding)=={'secret','subjects'}:
        servers={'alice','bob'} | ({'notelab'} if SEPARATE_NOTEBOOK else set())
        approved=servers | {'outsider'} | ({'notevisitor'} if SEPARATE_NOTEBOOK else set())
        worker_hosts={n:n for n in servers}
    else:
        raise ValueError('unknown commissioned Hub profile')
    if (not isinstance(people,dict) or set(people) != approved or len(set(people.values()))!=len(approved)
        or not all(isinstance(s,str) and SUB.fullmatch(s) for s in people.values())
        or not re.fullmatch('[a-f0-9]{64}',binding['secret'])
        or settings['passwords'] or set(settings['servers'])!=set(worker_hosts)):
        raise ValueError('invalid commissioned Hub OIDC binding')
    if any(not isinstance(entry,dict) or set(entry)!={'controlKey','serverToken'} or
           not all(isinstance(v,str) and re.fullmatch('[a-f0-9]{64}',v) for v in entry.values())
           for entry in settings['servers'].values()):
        raise ValueError('invalid commissioned Hub worker binding')
    FixedContainerSpawner.worker_hosts=worker_hosts
    HubOidcAuthenticator.subjects={s:n for n,s in people.items()}
    HubOidcAuthenticator.client_secret=binding['secret']
    c.JupyterHub.authenticator_class=HubOidcAuthenticator
    c.Authenticator.allowed_users=set(people)
    c.Authenticator.auto_login=True
    c.JupyterHub.tornado_settings={'log_function':log_request}
    c.ConfigurableHTTPProxy.command=['configurable-http-proxy','--change-origin']
    c.JupyterHub.redirect_to_server=False
    c.JupyterHub.default_url='/hub/home'
    c.Spawner.options_form='<p>Start your assigned notebook server.</p>'

"""Seahub custom-OAuth hook: existing commissioned accounts only."""
import hmac
import json
import logging
import re
import secrets
import time

import jwt
import requests
from django.http import HttpResponse, HttpResponseRedirect
from django.views.decorators.http import require_GET
from requests_oauthlib import OAuth2Session

from seahub import auth

DISJOINT_FILES = False

ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
ORIGIN = 'https://files.p0.home.arpa'
CLIENT = 'seafile-web'
PROTOCOL = ISSUER + '/protocol/openid-connect/'
REDIRECT = ORIGIN + '/oauth/callback/'
CA = '/run/secrets/identity-ca.pem'
UUID = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
HANDLE = re.compile(r'[A-Za-z0-9_-]{43}')
CLIENT_COMPLETE = re.compile(r'/client-sso/[a-f0-9]{60}/complete/')


def private_client_sso_logs(get_response):
    # The pinned stock handoff logs the rendezvous identifier on success and
    # in pending/error polling. Drop these events after Django sets up logging.
    for name in ('seahub.views.sso', 'seahub.api2.endpoints.sso.client_sso_link'):
        logger = logging.getLogger(name)
        logger.handlers[:] = [logging.NullHandler()]
        logger.propagate = False

    class HideHandoff(logging.Filter):
        def filter(self, record):
            return not any(path in record.getMessage() for path in ('/client-sso/', '/api2/client-sso-link/', '/oauth/callback/'))

    for name in ('django.request','django.server','gunicorn.access'):
        logging.getLogger(name).addFilter(HideHandoff())
    return get_response


def _response(status, redirect=None):
    result = HttpResponseRedirect(redirect) if redirect else HttpResponse(status=status)
    result['Cache-Control'] = 'no-store'
    result['Referrer-Policy'] = 'no-referrer'
    return result


def validate_site_bindings(value):
    if type(value) is not dict or type(value.get('subjects')) is not dict or type(value.get('secret')) is not str:
        raise ValueError('invalid OIDC site configuration')
    people = value['subjects']
    owner_only = DISJOINT_FILES and set(value) == {'secret','subjects','profile'} and value['profile']=='operator-only-v1'
    if owner_only:
        size_ok = len(people) == 1
    elif set(value) != {'secret','subjects'}:
        raise ValueError('unknown OIDC site profile')
    elif DISJOINT_FILES:
        names = {'fileswriter','filesreader','filesoutsider','officewriter','officereader','officeoutsider',
                 'phonefileswriter','phonefilesreader','phonefilesoutsider'}
        expected = {'labowner@p0.invalid'} | {n+'@p0.home.arpa' for n in names}
        size_ok = len(people) == len(expected) and set(people.values()) == expected
    else:
        size_ok = 1 <= len(people) <= 3
    if not re.fullmatch('[a-f0-9]{64}', value['secret']) or not size_ok or len(set(people.values())) != len(people):
        raise ValueError('invalid OIDC site binding')
    email_rule = (r'[a-z][a-z0-9]{3,19}@p0\.invalid' if owner_only
                  else r'[a-z][a-z0-9]{2,23}@p0\.(home\.arpa|invalid)')
    for sub, email in people.items():
        if (not UUID.fullmatch(sub) or not isinstance(email,str) or len(email)>128
                or not re.fullmatch(email_rule,email)):
            raise ValueError('invalid OIDC subject binding')
    return value


def _settings():
    with open('/run/secrets/seafile-oidc.json', encoding='ascii') as stream:
        return validate_site_bindings(json.load(stream))


@require_GET
def custom_oauth_login(request):
    # The maintained library generates the verifier and bound S256 challenge.
    state, nonce = (secrets.token_urlsafe(32) for _ in range(2))
    session = OAuth2Session(CLIENT, redirect_uri=REDIRECT, scope=['openid'], pkce='S256')
    url, _ = session.authorization_url(PROTOCOL+'auth', state=state, nonce=nonce)
    next_pages = request.GET.getlist('next')
    destination = next_pages[0] if len(next_pages) == 1 and CLIENT_COMPLETE.fullmatch(next_pages[0]) else '/my-libs/'
    request.session['p0_oidc'] = [state, nonce, session._code_verifier, int(time.time()), destination]
    return _response(302, url)


@require_GET
def custom_oauth_callback(request):
    record = request.session.pop('p0_oidc', None)
    _, states, codes = request.GET.getlist('error'), request.GET.getlist('state'), request.GET.getlist('code')
    if not record or _ or len(states)!=1 or len(codes)!=1 or not HANDLE.fullmatch(states[0]) or not re.fullmatch('[A-Za-z0-9._~-]{1,1024}',codes[0]):
        return _response(403)
    state, nonce, verifier, started, destination = record
    if not hmac.compare_digest(state,states[0]) or not 0 <= time.time()-started < 180:
        return _response(403)
    try:
        config = _settings()
        with OAuth2Session(CLIENT, redirect_uri=REDIRECT, scope=['openid']) as session:
            session.trust_env = False
            token = session.fetch_token(PROTOCOL+'token', client_secret=config['secret'], code=codes[0],
                                        code_verifier=verifier, verify=CA, allow_redirects=False, timeout=10)['id_token']
        if not isinstance(token,str) or len(token)>8192:
            return _response(403)
        header = jwt.get_unverified_header(token)
        with requests.Session() as session:
            session.trust_env = False
            r = session.get(PROTOCOL+'certs',timeout=10,verify=CA,allow_redirects=False)
            if r.status_code!=200 or len(r.content)>65536:
                return _response(403)
            keys = [k for k in r.json()['keys'] if k.get('kid')==header.get('kid') and k.get('alg')=='RS256' and k.get('use')=='sig' and k.get('kty')=='RSA']
        if header.get('alg')!='RS256' or not header.get('kid') or len(keys)!=1:
            return _response(403)
        claims = jwt.decode(token,jwt.PyJWK.from_dict(keys[0]).key,algorithms=['RS256'],issuer=ISSUER,audience=CLIENT,
                            options={'strict_aud':True,'require':['sub','iss','aud','exp','iat','nonce','azp']})
        if claims['azp']!=CLIENT or claims['nonce']!=nonce or not UUID.fullmatch(claims['sub']):
            return _response(403)
        email = config['subjects'].get(claims['sub'])
        if not email:
            return _response(403)
        user = auth.authenticate(remote_user=email)
        if not user or not user.is_active or user.is_staff:
            return _response(403)
        request.user = user
        auth.login(request,user)
        return _response(302,destination)
    except Exception:
        # Drop authentication library exception payloads and never log the redirect.
        return _response(403)

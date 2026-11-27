#!/usr/bin/python3
"""Native Donetick original chore/history and private outsider denial.

Original account enrollment is a separate gated native INSTALL action; this journey
never re-creates it on RESTORE. A lost acknowledgement retains its attempted intent.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import datetime
import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
from urllib.parse import quote, urlsplit
from a09_business import PrivateHostSession, assert_case, browser_args, decode, original_bridge, private, require, save, sealed_account

ASSERTIONS = {'authorization-denial', 'chore-history', 'membership-denial'}
ORIGIN = 'https://donetick.datamancy.net/'


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) ==
            {'owner', 'name', 'choreId', 'note', 'completionId'} and
            re.fullmatch(r'[a-z][a-z0-9_.-]{2,45}', oracle['owner']) and
            re.fullmatch(r'Original chore [a-f0-9]{24}', oracle['name']) and
            re.fullmatch(r'Original completion [a-f0-9]{24}', oracle['note']) and
            isinstance(oracle['choreId'], int) and oracle['choreId'] > 0 and
            isinstance(oracle['completionId'], int) and oracle['completionId'] > 0,
            'foreign original chore or history identity')


class DonetickNative:
    def __init__(self, context, phase):
        self.transport = PrivateHostSession(context, 'donetick.datamancy.net', phase)
        self.phase = phase
        self.context = context
        self.sessions = {}

    def group_session(self, account):
        """Each actor gets a fresh browser context and real Keycloak/gateway redirect.

        The selected proxy issues a datamancy.net-domain HttpOnly cookie; the
        native transport sends it only to the exact Donetick GROUP host. Only
        the selected GROUP host, issuer and gateway are reachable. A native
        Donetick password or bearer is never a substitute for the edge cookie.
        """
        require(all(isinstance(self.context.get(field), str) and
                    re.fullmatch(r'[a-f0-9]{64}', self.context[field]) for field in
                    ('sourceLeafSha256', 'sourceIdentityLeafSha256', 'sourceGatewayLeafSha256')) and
                len({self.context[field] for field in
                    ('sourceLeafSha256', 'sourceIdentityLeafSha256', 'sourceGatewayLeafSha256')}) == 3,
                'original GROUP issuer/gateway/Donetick leaves not bound')
        from playwright.sync_api import sync_playwright
        executable, args = browser_args(self.context, 'donetick.datamancy.net', self.phase)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=executable, headless=True, args=args)
            try:
                context = browser.new_context(ignore_https_errors=False, service_workers='block')
                page = context.new_page()
                def restrict(route):
                    uri = urlsplit(route.request.url)
                    allowed = uri.scheme == 'https' and uri.port is None and uri.hostname in {
                        'donetick.datamancy.net', 'auth.datamancy.net', 'keycloak-auth.datamancy.net'}
                    if self.phase == 'RESTORE' and route.request.method not in ('GET', 'HEAD'):
                        allowed = allowed and route.request.method == 'POST' and uri.hostname in {
                            'auth.datamancy.net', 'keycloak-auth.datamancy.net'}
                    if allowed: route.continue_()
                    else: route.abort()
                page.route('**/*', restrict)
                page.goto('https://keycloak-auth.datamancy.net/oauth2/start?rd=' +
                          quote(ORIGIN, safe=''), wait_until='domcontentloaded', timeout=30000)
                page.wait_for_url(lambda url: urlsplit(url).hostname == 'auth.datamancy.net', timeout=30000)
                page.locator('input[name=username]').fill(account['username'])
                page.locator('input[name=password]').fill(account['password'])
                page.locator('input[type=submit]').click(timeout=15000)
                page.wait_for_url(lambda url: urlsplit(url).hostname == 'donetick.datamancy.net', timeout=30000)
                found = [c for c in context.cookies(ORIGIN) if c['name'] == '_p0v3_edge' and
                         c['secure'] and c['httpOnly'] and c['path'] == '/' and
                         c['domain'].lstrip('.') == 'datamancy.net']
                require(len(found) == 1 and re.fullmatch(r'[A-Za-z0-9._~-]{24,512}', found[0]['value']),
                        'selected GROUP host did not issue original actor-specific edge session')
                return '_p0v3_edge=' + found[0]['value']
            finally:
                browser.close()

    def gateway_denial(self, outsider_sso, outsider_uuid, chore_id):
        """Independently authenticate the group-excluded issuer subject; never use app JWT.

        Both gateway /oauth2/auth identity readback and protected-site 403 use
        separate exact-host, PKIX+served-leaf HTTPS requests with this browser's
        own just-issued cookie. The Caddy GROUP route's terminal 403 has no body.
        """
        require(outsider_sso['username'] == 'outsider' and
                re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', outsider_uuid) and
                isinstance(chore_id, int) and chore_id > 0 and not self.sessions.get('outsider'),
                'designated outsider must be independent of GROUP native sessions')
        require(all(isinstance(self.context.get(field), str) and re.fullmatch(r'[a-f0-9]{64}', self.context[field])
                    for field in ('sourceLeafSha256', 'sourceGatewayLeafSha256', 'caSha256')) and
                hashlib.sha256(private(self.context['caFile'])).hexdigest() == self.context['caSha256'],
                'current graph issuer CA and served leaf pins missing')
        from playwright.sync_api import sync_playwright
        executable, args = browser_args(self.context, 'donetick.datamancy.net', self.phase)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=executable, headless=True, args=args)
            try:
                isolated = browser.new_context(ignore_https_errors=False, service_workers='block')
                require(not isolated.cookies(), 'gateway outsider inherited a browser session')
                page = isolated.new_page()
                def restrict(route):
                    uri = urlsplit(route.request.url)
                    allowed = uri.scheme == 'https' and uri.port is None and uri.hostname in {
                        'donetick.datamancy.net', 'auth.datamancy.net', 'keycloak-auth.datamancy.net'}
                    if self.phase == 'RESTORE' and route.request.method not in ('GET', 'HEAD'):
                        allowed = allowed and route.request.method == 'POST' and uri.hostname in {
                            'auth.datamancy.net', 'keycloak-auth.datamancy.net'}
                    if allowed: route.continue_()
                    else: route.abort()
                page.route('**/*', restrict)
                page.goto('https://keycloak-auth.datamancy.net/oauth2/start?rd=' +
                          quote(ORIGIN, safe=''), wait_until='domcontentloaded', timeout=30000)
                page.wait_for_url(lambda url: urlsplit(url).hostname == 'auth.datamancy.net', timeout=30000)
                page.locator('input[name=username]').fill(outsider_sso['username'])
                page.locator('input[name=password]').fill(outsider_sso['password'])
                page.locator('input[type=submit]').click(timeout=15000)
                page.wait_for_url(lambda url: urlsplit(url).hostname == 'donetick.datamancy.net', timeout=30000)
                cookies = [c for c in isolated.cookies(ORIGIN) if c['name'] == '_p0v3_edge' and
                           c['secure'] and c['httpOnly'] and c['path'] == '/' and
                           c['domain'].lstrip('.') == 'datamancy.net' and
                           re.fullmatch(r'[A-Za-z0-9._~-]{24,512}', c['value'])]
                require(len(cookies) == 1, 'authenticated gateway outsider did not receive its own edge session')
                cookie = '_p0v3_edge=' + cookies[0]['value']
                require(all(cookie != group_cookie for group_cookie, _ in self.sessions.values()),
                        'gateway outsider reused a GROUP session')
                auth_status, headers, _ = self._edge_get('keycloak-auth.datamancy.net', '/oauth2/auth', cookie)
                require(auth_status == 202 and headers.get('x-auth-request-user') == outsider_uuid and
                        not headers.get('x-auth-request-groups'),
                        'gateway session did not authenticate the exact excluded Keycloak subject')
                status, _, body = self._edge_get('donetick.datamancy.net',
                    '/api/v1/chores/' + str(chore_id), cookie)
                require(status == 403 and body == b'',
                        'authenticated gateway outsider reached upstream or did not receive terminal Caddy 403')
                return status
            finally:
                browser.close()

    def _edge_get(self, host, path, cookie):
        require(host in ('keycloak-auth.datamancy.net', 'donetick.datamancy.net') and
                (path == '/oauth2/auth' and host == 'keycloak-auth.datamancy.net' or
                 re.fullmatch(r'/api/v1/chores/[1-9][0-9]*', path) and host == 'donetick.datamancy.net') and
                re.fullmatch(r'_p0v3_edge=[A-Za-z0-9._~-]{24,512}', cookie),
                'gateway proof request escaped exact protected graph route')
        leaf = self.context['sourceGatewayLeafSha256'] if host.startswith('keycloak-auth.') else self.context['sourceLeafSha256']
        address = original_bridge(self.context, 'donetick.datamancy.net') if self.phase == 'RESTORE' else host
        tls = ssl.create_default_context(cadata=private(self.context['caFile']).decode())
        class Connection(http.client.HTTPSConnection):
            def connect(connection):
                raw = socket.create_connection((address, 443), connection.timeout)
                try:
                    connection.sock = tls.wrap_socket(raw, server_hostname=host)
                    require(hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest() == leaf,
                            'current gateway/site served leaf differs from sealed graph readback')
                except BaseException:
                    raw.close()
                    raise
        connection = Connection(host, 443, context=tls, timeout=20)
        try:
            connection.request('GET', path, headers={'Host': host, 'Cookie': cookie,
                'Accept': 'application/json', 'Cache-Control': 'no-store'})
            response = connection.getresponse()
            body = response.read(8193)
            require(len(body) <= 8192 and response.status in (202, 403),
                    'gateway identity or protected-route response is not bounded')
            return response.status, {k.lower(): v for k, v in response.getheaders()}, body
        finally:
            connection.close()

    def request(self, method, path, *, credential=None, token=None, payload=None, expected=(200,)):
        require(re.fullmatch(r'/api/v1/(?:auth/login|chores/\d*(?:/do|/history)?)', path) and
                (method != 'POST' or self.phase == 'INSTALL' or path == '/api/v1/auth/login'),
                'restored chore must never be recreated or completed')
        if path == '/api/v1/auth/login':
            require(method == 'POST' and credential is not None and token is None and
                    set(payload) == {'username', 'password'}, 'unsafe original Donetick login')
        else:
            require(credential is None and isinstance(token, str) and
                    re.fullmatch(r'[A-Za-z0-9_.-]{24,8192}', token), 'native owner bearer absent')
        headers = {'Content-Type': 'application/json'} if payload is not None else {}
        if credential is not None:
            require(credential['username'] in self.sessions, 'original actor GROUP SSO session absent')
            headers['Cookie'] = self.sessions[credential['username']][0]
        if token:
            matches = [(cookie, bearer) for cookie, bearer in self.sessions.values() if bearer == token]
            require(len(matches) == 1, 'Donetick bearer not bound to one independently authenticated GROUP session')
            headers['Cookie'] = matches[0][0]
            headers['Authorization'] = 'Bearer ' + token
        raw = None if payload is None else json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()
        return self.transport.request(method, path, headers=headers, body=raw, expected=expected)

    def login(self, account, sso_account):
        username = account['username']
        require(sso_account['username'] == username and sso_account['password'] != account['password'],
                'native credential cannot substitute for original issuer credential')
        require(username not in self.sessions and len(self.sessions) < 2,
                'original GROUP actor session must not be reused')
        cookie = self.group_session(sso_account)
        require(all(other != cookie for other, _ in self.sessions.values()),
                'owner and app non-member share an edge SSO cookie')
        self.sessions[username] = (cookie, None)
        try:
            result = self.request('POST', '/api/v1/auth/login', credential=account,
                                  payload={'username': username, 'password': account['password']})
            bearer = result.get('token') or result.get('access_token')
            require(isinstance(bearer, str) and re.fullmatch(r'[A-Za-z0-9_.-]{24,8192}', bearer) and
                    all(other != bearer for _, other in self.sessions.values() if other is not None),
                    'native original Donetick authentication missing or actor bearer shared')
            self.sessions[username] = (cookie, bearer)
            return bearer
        except BaseException:
            del self.sessions[username]
            raise

    def session_receipt(self, owner, app_nonmember, gateway_outsider):
        require(len({owner['username'], app_nonmember['username'], gateway_outsider['username']}) == 3 and
                len({owner['password'], app_nonmember['password'], gateway_outsider['password']}) == 3 and
                set(self.sessions) == {owner['username'], app_nonmember['username']} and
                all(token is not None for _, token in self.sessions.values()),
                'two distinct live GROUP actor sessions required')
        return { 'schemaVersion': 1, 'host': 'donetick.datamancy.net',
            'owner': owner['username'], 'appNonMember': app_nonmember['username'],
            'appNonMemberSubject': app_nonmember['username'],
            'gatewayOutsiderSubject': gateway_outsider['username'],
            'ownerCredentialSha256': hashlib.sha256(
                private(self.context['ownerCredentialFile'])).hexdigest(),
            'appNonMemberCredentialSha256': hashlib.sha256(
                private(self.context['appNonMemberCredentialFile'])).hexdigest(),
            'gatewayOutsiderCredentialSha256': hashlib.sha256(
                private(self.context['outsiderCredentialFile'])).hexdigest(),
            'ownerSsoCredentialSha256': hashlib.sha256(
                private(self.context['ownerSsoCredentialFile'])).hexdigest(),
            'appNonMemberSsoCredentialSha256': hashlib.sha256(
                private(self.context['appNonMemberSsoCredentialFile'])).hexdigest(),
            'gatewayOutsiderSsoCredentialSha256': hashlib.sha256(
                private(self.context['gatewayOutsiderSsoCredentialFile'])).hexdigest(),
            'ownerCookie': self.sessions[owner['username']][0],
            'appNonMemberCookie': self.sessions[app_nonmember['username']][0] }


def execute(request, backend_factory=DonetickNative):
    phase, required = assert_case(request, 'donetick', 'HEADLESS', {'NATIVE'}, ASSERTIONS)
    ctx = request['context']
    require(ctx['origin'] == ORIGIN, 'foreign Donetick original site')
    owner = sealed_account(ctx, 'ownerCredentialFile')
    app_nonmember = sealed_account(ctx, 'appNonMemberCredentialFile')
    gateway_outsider = sealed_account(ctx, 'outsiderCredentialFile')
    owner_sso = sealed_account(ctx, 'ownerSsoCredentialFile')
    app_sso = sealed_account(ctx, 'appNonMemberSsoCredentialFile')
    gateway_sso = sealed_account(ctx, 'gatewayOutsiderSsoCredentialFile')
    require(owner['username'] == 'owner' and app_nonmember['username'] == 'app-nonmember' and
            gateway_outsider['username'] == 'outsider' and
            ctx.get('appNonMemberSubject') == app_nonmember['username'] and
            ctx.get('gatewayOutsiderSubject') == gateway_outsider['username'] and
            owner_sso['username'] == owner['username'] and app_sso['username'] == app_nonmember['username'] and
            gateway_sso['username'] == gateway_outsider['username'] and
            len({owner['password'], app_nonmember['password'], gateway_outsider['password'],
                 owner_sso['password'], app_sso['password'], gateway_sso['password']}) == 6 and
            len({ctx[field] for field in ('ownerCredentialFile', 'appNonMemberCredentialFile',
                 'outsiderCredentialFile', 'ownerSsoCredentialFile', 'appNonMemberSsoCredentialFile',
                 'gatewayOutsiderSsoCredentialFile')}) == 6 and
            all(isinstance(ctx.get(field), str) and re.fullmatch(
                r'[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', ctx[field])
                for field in ('ownerIssuerSubjectUuid', 'appNonMemberIssuerSubjectUuid',
                              'gatewayOutsiderIssuerSubjectUuid')) and
            len({ctx[field] for field in ('ownerIssuerSubjectUuid', 'appNonMemberIssuerSubjectUuid',
                                         'gatewayOutsiderIssuerSubjectUuid')}) == 3,
            'Donetick native, issuer and gateway outsider grants must remain distinct')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(oracle['owner'] == owner['username'], 'original owner identity was replaced')
    else:
        require(request['sourceOracle'] is None, 'install inherited foreign chore oracle')
        nonce = secrets.token_hex(12)
        oracle = {'owner': owner['username'], 'name': 'Original chore ' + nonce,
                  'choreId': 0, 'note': 'Original completion ' + nonce, 'completionId': 0}
    native = backend_factory(ctx, phase)
    token = native.login(owner, owner_sso)
    root = Path(request['artifactDirectory'])
    if phase == 'INSTALL':
        save(root / 'donetick-create-intent.json', {'name': oracle['name'], 'owner': oracle['owner']})
        created = native.request('POST', '/api/v1/chores/', token=token, payload={
            'name': oracle['name'], 'description': 'Private original chore', 'frequencyType': 'once',
            'assignStrategy': 'no_assignee', 'assignees': [], 'isActive': True, 'notification': False,
            'nextDueDate': datetime.datetime.now(datetime.timezone.utc).isoformat()})
        oracle['choreId'] = created['res']
    require(isinstance(oracle['choreId'], int) and oracle['choreId'] > 0,
            'original chore creation not acknowledged')
    path = '/api/v1/chores/' + str(oracle['choreId'])
    chore = native.request('GET', path, token=token)
    require(chore['res']['name'] == oracle['name'], 'original chore ID/content unavailable')
    if phase == 'INSTALL':
        save(root / 'donetick-completion-intent.json',
             {'sourceChoreId': oracle['choreId'], 'note': oracle['note']})
        native.request('POST', path + '/do', token=token, payload={'notes': oracle['note']})
    history = native.request('GET', path + '/history', token=token)['res']
    require(isinstance(history, list), 'original chore history unavailable')
    matches = [item for item in history if item.get('notes') == oracle['note']]
    require(len(matches) == 1 and isinstance(matches[0].get('id'), int) and matches[0]['id'] > 0,
            'original completion ID/note missing or duplicated')
    if phase == 'INSTALL':
        oracle['completionId'] = matches[0]['id']
    oracle_check(oracle)
    require(matches[0]['id'] == oracle['completionId'], 'original completion history ID changed')
    app_token = native.login(app_nonmember, app_sso)
    denied = native.request('GET', path, token=app_token, expected=(401, 403, 404))
    require(not isinstance(denied.get('res'), dict), 'app non-member read original private chore')
    # Runs only inside this post-startup selected native case. Never require the
    # future gateway result when preparing the source/issuer for startup.
    gateway_status = native.gateway_denial(gateway_sso, ctx['gatewayOutsiderIssuerSubjectUuid'],
                                            oracle['choreId'])
    require(gateway_status == 403, 'designated issuer outsider did not receive gateway denial')
    root = Path(request['artifactDirectory'])
    binding = request['invocation']['binding']
    require(re.fullmatch(r'q-[a-f0-9]{12}', binding['generationId']), 'gateway proof generation absent')
    artifacts = {'donetick-gateway-denial-proof.json': save(root / 'donetick-gateway-denial-proof.json', {
        'schemaVersion': 1, 'generationId': binding['generationId'],
        'invocationId': request['invocation']['invocationId'], 'phase': phase,
        'host': 'donetick.datamancy.net', 'gatewayOutsiderSubject': gateway_outsider['username'],
        'gatewayOutsiderIssuerSubjectUuid': ctx['gatewayOutsiderIssuerSubjectUuid'],
        'httpStatus': gateway_status})}
    session_sha = None
    if phase == 'INSTALL':
        # This sealed case-only file is for the core-held independent actor query,
        # never a public oracle, stdout, bearer grant or RESTORE session replay.
        sessions = native.session_receipt(owner, app_nonmember, gateway_outsider)
        binding = request['invocation']['binding']
        require(isinstance(binding.get('generationId'), str) and
                re.fullmatch(r'q-[a-f0-9]{12}', binding['generationId']) and
                isinstance(ctx.get('bundleSha256'), str) and
                re.fullmatch(r'[a-f0-9]{64}', ctx['bundleSha256']),
                'generation-bound original GROUP session context absent')
        sessions.update(ownerIssuerSubjectUuid=ctx['ownerIssuerSubjectUuid'],
                        appNonMemberIssuerSubjectUuid=ctx['appNonMemberIssuerSubjectUuid'],
                        gatewayOutsiderIssuerSubjectUuid=ctx['gatewayOutsiderIssuerSubjectUuid'],
                        generationId=binding['generationId'], bundleSha256=ctx['bundleSha256'],
                        invocationId=request['invocation']['invocationId'],
                        originalChoreId=oracle['choreId'], originalChoreName=oracle['name'],
                        sourceLeafSha256=ctx['sourceLeafSha256'],
                        sourceIdentityLeafSha256=ctx['sourceIdentityLeafSha256'],
                        sourceGatewayLeafSha256=ctx['sourceGatewayLeafSha256'],
                        caSha256=ctx['caSha256'])
        session_sha = save(root / 'donetick-group-sessions.json', sessions)
    receipt = save(root / 'donetick-native-proof.json',
                   {'originalChoreId': oracle['choreId'], 'originalCompletionId': oracle['completionId'],
                    'phase': phase, 'appNonMemberDenied': True,
                    'appNonMemberSubject': app_nonmember['username'],
                    'gatewayOutsiderSubject': ctx['gatewayOutsiderSubject'],
                    'privateGroupSessionsSha256': session_sha})
    artifacts['donetick-native-proof.json'] = receipt
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
            'oracle': oracle, 'assertions': {name: True for name in sorted(required)},
            'artifacts': artifacts}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    from a09_business import private
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Original chore effect uncertain; retain attempted intents, never replay') from None


if __name__ == '__main__':
    main()

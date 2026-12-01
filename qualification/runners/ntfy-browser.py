#!/usr/bin/python3
"""One selected r10 ntfy WEB QClient: real original-owner OIDC, GROUP and UI."""
if not __debug__:
    raise SystemExit('Optimized Python refused before effects')
import argparse
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit
import a08_collaboration as proofs

_source = importlib.util.spec_from_file_location('ntfy_original_native', Path(__file__).with_name('ntfy-native.py'))
ntfy = importlib.util.module_from_spec(_source)
_source.loader.exec_module(ntfy)
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
ISSUER = 'https://auth.datamancy.net/realms/p0v3'
GATEWAY = 'keycloak-auth.datamancy.net'
COOKIE = '_p0v3_edge'


def execute_appliance_browser(*args):
    import runpy
    if args[0]['case'] != 'ntfy--workflow--web--browser':
        raise ValueError('Foreign ntfy appliance case')
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](*args)


def save(path, content):
    data = content if isinstance(content, bytes) else json.dumps(content, sort_keys=True,
                                                                  separators=(',', ':')).encode()
    ntfy.need(path.is_absolute() and path.parent.is_dir() and len(data) in range(1, 4194305))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        ntfy.need(os.write(fd, data) == len(data), 'Incomplete original ntfy result')
        os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return ntfy.digest(data)


def inherited_owner(context):
    raw = ntfy.sealed(context, 'ntfyOriginalOwner')
    person = json.loads(raw)
    password = ntfy.sealed(context, 'ntfyCompletedPassword', 8192).decode().strip()
    seed = json.loads(ntfy.sealed(context, 'ntfyCompletedTotp', 8192))
    ntfy.need(set(person) == {'subject', 'username'} and person['username'] == 'owner' and
              re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', person['subject']) and
              person['subject'] == context['ntfyOriginalOwnerSubject'] and
              re.fullmatch(r'[a-f0-9]{64}', password) and
              set(seed) == {'seed', 'algorithm'} and seed['algorithm'] == 'sha256' and
              re.fullmatch(r'[A-Z2-7]{16,128}', seed['seed']),
              'No completed ORIGINAL Keycloak owner password/TOTP custody')
    return person, password, seed


def selected_endpoints(context):
    ntfy.need(all(ntfy.HASH.fullmatch(context[name]) for name in
                  ('ntfyIssuerLeafSha256', 'ntfyGatewayLeafSha256')) and
              context['ntfyIssuerCaSha256'] == context['ntfyGatewayCaSha256'] == context['ntfyCaSha256'] and
              context['ntfyPublisherAddress'] == context['ntfyScopedAddress'],
              'Selected issuer/gateway must use the owner-verified Caddy trust')
    # Each of these addresses and leaves is independently verified by C1
    # against the exact selected Caddy ingress-control CID before case start.
    addresses = {ntfy.WEB: context['ntfyScopedAddress'], ntfy.NATIVE: context['ntfyPublisherAddress'],
                 'auth.datamancy.net': context['ntfyIssuerAddress'],
                 GATEWAY: context['ntfyGatewayAddress']}
    for address in addresses.values():
        ip = ipaddress.ip_address(address)
        ntfy.need(ip.version == 4 and ip.is_private and not ip.is_loopback and
                  not ip.is_link_local and not ip.is_unspecified,
                  'OIDC route is not on selected private Caddy')
    return addresses


def selected_issuer(context, ca):
    connection = ntfy._PrivateConnection('auth.datamancy.net', context['ntfyIssuerAddress'],
                                          ca, context['ntfyIssuerLeafSha256'])
    try:
        connection.request('GET', '/realms/p0v3/.well-known/openid-configuration')
        response = connection.getresponse()
        body = response.read(65537)
        ntfy.need(response.status == 200 and len(body) <= 65536 and
                  json.loads(body)['issuer'] == ISSUER and not response.getheader('Location'),
                  'Selected original Keycloak issuer could not be observed')
    finally:
        connection.close()


def gateway_readback(context, ca, cookies, subject):
    # The auth gateway's actual /oauth2/auth response exposes authenticated
    # server-derived UUID/groups. A URL, bearer token or browser-side DOM label
    # cannot supply this result. Never store the Cookie header itself.
    header = '; '.join(cookie['name'] + '=' + cookie['value'] for cookie in cookies)
    ntfy.need(header and len(header) <= 8192)
    connection = ntfy._PrivateConnection(GATEWAY, context['ntfyGatewayAddress'],
                                          ca, context['ntfyGatewayLeafSha256'])
    try:
        connection.request('GET', '/oauth2/auth', headers={
            'Cookie': header, 'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': ntfy.WEB,
            'X-Auth-Request-Redirect': 'https://' + ntfy.WEB + '/'})
        response = connection.getresponse()
        body = response.read(4097)
        observed = {key.lower(): value for key, value in response.getheaders()}
        uuid = observed.get('x-auth-request-user', '')
        groups = [value.strip() for value in observed.get('x-auth-request-groups', '').split(',') if value.strip()]
        username = observed.get('x-auth-request-preferred-username', '')
        ntfy.need(response.status == 202 and len(body) <= 4096 and
                  not response.getheader('Location') and uuid == subject and username == 'owner' and
                  len(groups) == len(set(groups)) and any(g in ('admins', 'operators') for g in groups),
                  'Selected issuer did not admit original owner as actual GROUP member')
        return response.status, uuid, groups, username
    finally:
        connection.close()


def begin_login(request, root, context, person):
    """Fsync one-use authorization intent BEFORE launching Chromium or contacting issuer."""
    invocation = request['invocation']; phase = invocation['binding']['phase']
    identity = invocation['binding']['generationId']; case_intent = ntfy.private(root / 'intent.json')
    expected = ntfy.digest(case_intent)
    parsed = json.loads(case_intent)
    ntfy.need(parsed['invocationId'] == invocation['invocationId'] and
              parsed['binding']['generationId'] == identity and parsed['binding']['phase'] == phase and
              parsed['serviceId'] == 'ntfy' and parsed['surface'] == 'WEB')
    attempt = {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
               'generationId': identity, 'bundleSha256': context['bundleSha256'],
               'caseIntentSha256': expected, 'phase': phase, 'ownerSubject': person['subject'],
               'ownerCustodySha256': context['ntfyOriginalOwnerSha256'],
               'completedPasswordSha256': context['ntfyCompletedPasswordSha256'],
               'completedTotpSha256': context['ntfyCompletedTotpSha256'],
               'host': ntfy.WEB, 'issuerHost': 'auth.datamancy.net',
               'gatewayHost': GATEWAY, 'operation': 'ORIGINAL_OWNER_OIDC_GROUP_LOGIN_ONCE'}
    return save(root / 'ntfy-web-login.intent.json', attempt)


def browser_login(page, profile, request, root, context, ca, person, password, seed, totp, intent_sha):
    """Login runs inside this case's only QClient after its durable pre-effect intent."""
    invocation = request['invocation']
    identity = invocation['binding']['generationId']
    artifacts = {'ntfy-web-login.intent.json': intent_sha}
    selected_issuer(context, ca)
    callback = []
    def responded(response):
        uri = urlsplit(response.url)
        if uri.scheme == 'https' and uri.hostname == GATEWAY and uri.path == '/oauth2/callback':
            callback.append((response.status, ntfy.digest(response.url.encode())))
    page.on('response', responded)
    page.goto('https://' + ntfy.WEB + '/', wait_until='domcontentloaded', timeout=30000)
    page.wait_for_url(re.compile(r'^https://auth\.datamancy\.net/realms/p0v3/'), timeout=30000)
    page.locator('input[name=username]').fill('owner')
    page.locator('input[name=password]').fill(password)
    page.locator('#kc-login').click()
    page.locator('input[name=otp]').wait_for(timeout=30000)
    # Reuse reviewed original Keykeeper RFC6238 implementation; no direct grant.
    page.locator('input[name=otp]').fill(totp(seed['seed'], seed['algorithm']))
    page.locator('input[type=submit]').first.click()
    page.wait_for_url(lambda value: urlsplit(str(value)).hostname == ntfy.WEB, timeout=30000)
    ntfy.need(len(callback) == 1 and callback[0][0] in (302, 303),
              'No one-use selected Keycloak OIDC callback observed')
    group_page = page.goto('https://' + ntfy.WEB + '/', wait_until='domcontentloaded', timeout=30000)
    ntfy.need(group_page is not None and group_page.status == 200 and urlsplit(page.url).hostname == ntfy.WEB,
              'Browser has no actually admitted Caddy GROUP app entry')
    account = page.goto(ISSUER + '/account/', wait_until='domcontentloaded', timeout=30000)
    body = page.locator('body').inner_text(timeout=15000)
    ntfy.need(account is not None and account.status == 200 and
              urlsplit(page.url).hostname == 'auth.datamancy.net' and
              'owner' in body.lower(), 'Original Keycloak account was not authenticated')
    issuer_result = {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                     'generationId': identity, 'bundleSha256': context['bundleSha256'],
                     'issuer': ISSUER, 'expectedSubject': person['subject'], 'username': 'owner',
                     'loginIntentSha256': artifacts['ntfy-web-login.intent.json'],
                     'callbackUrlSha256': callback[0][1], 'accountPageSha256': ntfy.digest(body.encode()),
                     'accountStatus': account.status,
                     'issuerLeafSha256': context['ntfyIssuerLeafSha256']}
    artifacts['ntfy-issuer-result.json'] = save(root / 'ntfy-issuer-result.json', issuer_result)
    page.goto('https://' + ntfy.WEB + '/', wait_until='domcontentloaded', timeout=30000)
    storage = profile.storage_state()
    # Selected auth-gateway env explicitly uses datamancy.net,.datamancy.net.
    # Preserve the *actual* cookie domain. Never rewrite it to satisfy a verifier.
    cookies = [c for c in storage['cookies'] if c.get('name') == COOKIE and
               c.get('domain') in ('datamancy.net', '.datamancy.net')]
    ntfy.need(len(cookies) == 1 and cookies[0]['secure'] and cookies[0]['httpOnly'] and
              cookies[0]['path'] == '/' and cookies[0]['sameSite'] == 'Lax' and
              cookies[0]['expires'] > time.time(), 'Original GROUP cookie missing or wrong scope')
    session = {'cookies': cookies, 'origins': []}
    artifacts['ntfy-browser-session.json'] = save(root / 'ntfy-browser-session.json', session)
    status, subject, groups, username = gateway_readback(context, ca, cookies, person['subject'])
    gateway_result = {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                      'generationId': identity, 'bundleSha256': context['bundleSha256'],
                      'host': ntfy.WEB, 'gatewayHost': GATEWAY, 'gatewayPath': '/oauth2/auth',
                      'issuer': ISSUER, 'httpStatus': status, 'subject': subject,
                      'username': username, 'groups': groups,
                      'gatewayLeafSha256': context['ntfyGatewayLeafSha256'],
                      'issuerResultSha256': artifacts['ntfy-issuer-result.json'],
                      'sessionSha256': artifacts['ntfy-browser-session.json'],
                      'loginIntentSha256': artifacts['ntfy-web-login.intent.json']}
    artifacts['ntfy-gateway-observation.json'] = save(root / 'ntfy-gateway-observation.json', gateway_result)
    return artifacts


def load_totp():
    source = Path(__file__).with_name('keykeeper-browser.py')
    ntfy.need(source.is_file() and not source.is_symlink() and
              ntfy.digest(source.read_bytes()) ==
                  '228092a50b25ac2868c3b38b8e581bcd30225a29654cd4b15a7c892f26de2045')
    spec = importlib.util.spec_from_file_location('keykeeper_browser_ntfy', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.totp


def execute(request):
    invocation = request['invocation']; context = request['context']
    phase = invocation['binding']['phase']; root = Path(request['artifactDirectory'])
    required = ASSERTIONS | (RESTORE if phase == 'RESTORE' else set())
    ntfy.need(invocation['serviceId'] == 'ntfy' and invocation['surface'] == 'WEB' and
              invocation['variant'] == 'BROWSER' and invocation['journey'] == 'workflow' and
              request['url'] == 'https://' + ntfy.WEB + '/' and
              set(invocation['requiredAssertions']) == required and root.is_dir())
    manifest = json.loads(ntfy.private(context['manifest']['path'], 4194304))
    grants, ca = ntfy.binding(request, manifest, ntfy.WEB)
    reader = ntfy.Client(context, ntfy.WEB, ca, phase)
    if phase == 'RESTORE':
        oracle = request['sourceOracle']
        ntfy.oracle_input(oracle, context, phase, invocation['surface'],
                          invocation['binding']['generationId'])
        proofs.startup(ntfy.startup_request(request), oracle, set())
    else:
        ntfy.need(phase == 'INSTALL' and request['sourceOracle'] is None)
    person, password, seed = inherited_owner(context)
    addresses = selected_endpoints(context)
    binary = Path(context['browserExecutable'])
    ntfy.need(binary.is_file() and not binary.is_symlink() and
              ntfy.digest(binary.read_bytes()) == context['browserSha256'])
    # Browser lives inside the already admitted one-use QClient. Every original
    # hostname is mapped to its independently owner-selected private Caddy IP.
    args = ['--no-proxy-server', '--disable-extensions', '--no-sandbox',
            '--host-resolver-rules=' + ', '.join('MAP ' + host + ' ' + addr
                 for host, addr in sorted(addresses.items())) + ', EXCLUDE localhost']
    totp = load_totp()
    login_intent_sha = begin_login(request, root, context, person)
    from playwright.sync_api import sync_playwright
    artifacts = {}
    with sync_playwright() as playwright:
        app = playwright.chromium.launch(executable_path=str(binary), headless=True, args=args)
        try:
            profile = app.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False)
            page = profile.new_page()
            def routes(route):
                uri = urlsplit(route.request.url)
                if (uri.scheme == 'https' and uri.hostname in addresses and uri.port is None and
                    uri.username is None and uri.password is None) or uri.scheme in ('blob', 'data'):
                    route.continue_()
                else:
                    route.abort()
            page.route('**/*', routes)
            artifacts.update(browser_login(page, profile, request, root, context, ca,
                                           person, password, seed, totp, login_intent_sha))
            if phase == 'INSTALL':
                topic = 'webservices-alerts'
                text = 'p0v3 original web notification ' + invocation['invocationId']
                native = dict(context, ntfySelectedHost=ntfy.NATIVE,
                              ntfyScopedAddress=context['ntfyPublisherAddress'],
                              ntfyLeafSha256=context['ntfyPublisherLeafSha256'])
                ntfy.need(context['ntfyPublisherCaSha256'] == context['ntfyCaSha256'] and
                          context['ntfyPublisherAddress'] == context['ntfyScopedAddress'])
                publisher = ntfy.Client(native, ntfy.NATIVE, ca, phase)
                ntfy.intent(root, phase, invocation['invocationId'], topic, text.encode())
                status, payload = publisher.call('POST', '/' + topic, grants['publisherToken'], text.encode())
                ntfy.need(status == 200 and len(payload) <= 4096, 'Original web send uncertain')
                sent = json.loads(payload)
                ntfy.need(sent['topic'] == topic and sent['message'] == text and
                          re.fullmatch(r'[A-Za-z0-9]{1,64}', sent['id']) and
                          type(sent['expires']) is int and sent['expires'] > time.time() + 3600)
                oracle = {'topic': topic, 'message': text, 'eventId': sent['id'],
                          'expires': sent['expires'],
                          'originalGenerationId': invocation['binding']['generationId'],
                          'originalNtfyGrantSha256': context['ntfyOriginalGrantSha256'],
                          'originalNtfyConfigSha256': context['ntfySealedConfigSha256']}
            ntfy.oracle_input(oracle, context, phase, invocation['surface'],
                              invocation['binding']['generationId'])
            ntfy.message(reader, oracle['topic'], grants['ssoToken'], oracle['eventId'],
                         oracle['message'], oracle['expires'])
            ntfy.authenticated_denial(reader, oracle['topic'], grants['ownerToken'])
            ntfy.authenticated_denial(reader, oracle['topic'], grants['publisherToken'])
            code, denied = reader.call('GET', '/' + oracle['topic'] + '/json?poll=1&since=all')
            ntfy.need(code in (302, 303, 401, 403), 'Anonymous web read allowed')
            ntfy.denial_body(code, denied)
            page.get_by_role('button', name=re.compile('add subscription|subscribe', re.I)).first.click(timeout=10000)
            page.get_by_role('textbox').last.fill(oracle['topic'])
            page.get_by_role('button', name=re.compile('^(subscribe|add)$', re.I)).last.click(timeout=10000)
            page.get_by_text(oracle['message'], exact=True).wait_for(timeout=30000)
        finally:
            app.close()
    proof = {'topic': oracle['topic'], 'eventId': oracle['eventId'], 'originalMessageVisible': True,
             'groupAdmissionSha256': artifacts['ntfy-gateway-observation.json'],
             'originalNtfyGrantSha256': context['ntfyOriginalGrantSha256']}
    artifacts['ntfy-web-readback.json'] = save(root / 'ntfy-web-readback.json', proof)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(required)}, 'oracle': oracle,
            'artifacts': artifacts}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        save(Path(args.result), execute(json.loads(ntfy.private(args.request, 1048576))))
    except Exception as exc:
        print('Selected r10 ntfy browser refused: ' + type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)

#!/usr/bin/env python3
"""Official Chromium Keycloak login, required password/TOTP actions, original subject recovery."""
if not __debug__:
    raise SystemExit('Optimized Python is prohibited before imports/effects')
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import sys
from urllib.parse import parse_qs, urljoin, urlsplit

BROWSER_HELPER_SHA256 = '228092a50b25ac2868c3b38b8e581bcd30225a29654cd4b15a7c892f26de2045'


def helper(path):
    path = Path(path)
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != BROWSER_HELPER_SHA256:
        raise RuntimeError('Browser identity helper bytes changed')
    spec = importlib.util.spec_from_file_location('keeper_browser_helper', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def operator_authorize(context, authorization_url, browser_factory=None):
    """Protected controller fixture: real owner password+TOTP UI completes the staged
    identity-controller S256 PKCE authorization; returns only a one-use fixed callback URL
    for identity_secrets.OperatorPkce.redeem. Never publishes it as acceptance evidence.
    """
    h = helper(Path(__file__).resolve().with_name('keykeeper-browser.py'))
    url = urlsplit(authorization_url)
    parameters = parse_qs(url.query, strict_parsing=True)
    h.need(url.scheme == 'https' and url.netloc == 'auth.datamancy.net' and
           url.path == '/realms/p0v3/protocol/openid-connect/auth' and not url.fragment and
           set(parameters) == {'client_id', 'redirect_uri', 'response_type', 'scope', 'state',
                               'code_challenge', 'code_challenge_method'} and
           all(len(values) == 1 for values in parameters.values()) and
           parameters['client_id'] == ['identity-controller'] and
           parameters['redirect_uri'] == ['https://start.datamancy.net/identity/operator/callback'] and
           parameters['response_type'] == ['code'] and parameters['scope'] == ['openid'] and
           parameters['code_challenge_method'] == ['S256'] and
           re.fullmatch(r'[A-Za-z0-9_-]{32,128}', parameters['state'][0]) and
           re.fullmatch(r'[A-Za-z0-9_-]{43}', parameters['code_challenge'][0]),
           'Fixed operator PKCE issuer, challenge, callback and state required')
    binary = Path(context['browserExecutable'])
    h.need(binary.is_absolute() and binary.resolve() == binary and binary.is_file() and
           h.sha(binary.read_bytes()) == context['browserSha256'])
    owner = json.loads(h.private(context['originalOwnerCustodyFile']))
    h.need(re.fullmatch(r'[a-f0-9-]{36}', owner.get('subject', '')) and owner.get('username') == 'owner')
    h.need(context.get('originalOwnerFirstUse') is None and
           set(owner) == {'subject', 'username'},
           'Operator authorization may use only the completed inherited owner')
    password = h.private(context['operatorPasswordFile']).decode().strip()
    otp = json.loads(h.private(context['operatorTotpFile']))
    h.need(otp.get('algorithm') == 'sha256' and
           re.fullmatch(r'[A-Z2-7]{16,128}', otp.get('seed', '')),
           'Completed original owner MFA custody required')
    h.need(16 <= len(password) <= 256 and '\n' not in password,
           'Original owner password absent')
    # Record the one-use authorization attempt BEFORE the selected issuer can
    # issue a code. Lost callback/ACK cannot silently authorize a second login.
    attempt = Path(context.get('operatorCustodyDirectory',
                               str(Path(context['originalOwnerCustodyFile']).parent)))
    h.need(attempt.is_absolute() and attempt.resolve() == attempt and
           attempt.stat().st_uid == os.getuid() and (attempt.stat().st_mode & 0o777) == 0o700)
    h.save(attempt / 'identity-operator-attempted.json',
           {'ownerSubject': owner['subject'], 'issuer': 'https://auth.datamancy.net/realms/p0v3',
            'authorizationUrlSha256': h.sha(authorization_url.encode())})
    sync = os.open(attempt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(sync)
    finally: os.close(sync)
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=str(binary), headless=True)
    else:
        playwright = None
    instance = None
    try:
        instance = browser_factory()
        browser_context = instance.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False)
        page = browser_context.new_page()
        page.route('**/*', lambda route: route.continue_() if
                   urlsplit(route.request.url).scheme == 'https' and
                   urlsplit(route.request.url).hostname in {'auth.datamancy.net', 'start.datamancy.net'} and
                   urlsplit(route.request.url).port is None else route.abort())
        page.goto(authorization_url, wait_until='domcontentloaded')
        page.locator('input[name=username]').fill('owner')
        page.locator('input[name=password]').fill(password)
        page.locator('#kc-login').click()
        page.locator('input[name=otp]').wait_for(timeout=20000)
        page.locator('input[name=otp]').fill(h.totp(otp['seed'], otp['algorithm']))
        page.locator('input[type=submit]').first.click()
        # The separate operator exchange never replays owner required actions.
        page.wait_for_url(re.compile(r'^https://start\.datamancy\.net/identity/operator/callback\?'), timeout=30000)
        callback = urlsplit(page.url)
        code = parse_qs(callback.query, strict_parsing=True)
        h.need(callback.scheme == 'https' and callback.netloc == 'start.datamancy.net' and
               callback.path == '/identity/operator/callback' and not callback.fragment and
               set(code) == {'code', 'state'} and len(code['code']) == len(code['state']) == 1 and
               code['state'][0] == parameters['state'][0] and 16 <= len(code['code'][0]) <= 4096,
               'Unsolicited or foreign owner authorization callback')
        return page.url
    finally:
        if instance is not None: instance.close()
        if playwright is not None: playwright.stop()


def owner_browser_credentials(context, target, phase, root, h):
    """C1's phase-explicit original owner projection, checked before any browser effect.

    Only Keycloak WEB INSTALL can see the original temporary credential. All
    other browsers use protected copies of the completed Keycloak WEB password
    and TOTP; none can update either original credential.
    """
    flag = context.get('originalSubjectFirstUse')
    h.need(type(flag) is bool and flag == (target == 'keycloak' and phase == 'INSTALL'),
           'Only Keycloak WEB INSTALL may perform the sealed owner first use')
    proofs = root / 'owner-proofs'
    h.need(proofs.resolve(strict=True) == proofs and proofs.is_dir() and proofs.stat().st_uid == os.getuid() and
           (proofs.stat().st_mode & 0o777) == 0o700 and
           Path(context['originalOnboardingCustodyFile']) == proofs / 'identity-original-owner.json' and
           Path(context['newPasswordFile']) == proofs / 'identity-operator-password.txt' and
           re.fullmatch(r'[a-f0-9]{64}', context['originalOnboardingCustodySha256']),
           'Selected owner source and case-local password path required')
    raw = h.private(context['originalOnboardingCustodyFile'])
    h.need(h.sha(raw) == context['originalOnboardingCustodySha256'],
           'Original owner input differs from C1 sealed source')
    custody = json.loads(raw)
    h.need(set(custody) == ({'subject', 'username', 'temporaryPassword'} if flag else
                            {'subject', 'username'}) and
           re.fullmatch(r'[a-f0-9-]{36}', custody['subject']) and custody['username'] == 'owner',
           'Inherited owner cannot receive original temporary password')
    if flag:
        h.need(Path(context['custodyDirectory']) == proofs and
               'originalTotpFile' not in context and
               re.fullmatch(r'[a-f0-9]{64}', custody['temporaryPassword']) and
               not os.path.lexists(context['newPasswordFile']) and
               not os.path.lexists(proofs / 'identity-browser-totp.json'),
               'Original first-use custody must be unspent and case-local')
        return custody, custody['temporaryPassword'], True
    h.need('custodyDirectory' not in context and
           Path(context['originalTotpFile']) == proofs / 'identity-browser-totp.json',
           'Inherited owner custody must come from completed predecessor')
    password = h.private(context['newPasswordFile']).decode().strip()
    otp = json.loads(h.private(context['originalTotpFile']))
    h.need(re.fullmatch(r'[a-f0-9]{64}', password) and
           set(otp) == {'seed', 'algorithm'} and otp['algorithm'] == 'sha256' and
           re.fullmatch(r'[A-Z2-7]{16,128}', otp['seed']),
           'Original completed password/TOTP predecessor is absent')
    return custody, password, False


ACCOUNT = 'https://auth.datamancy.net/realms/p0v3/account/'
REQUIRED = 'https://auth.datamancy.net/realms/p0v3/login-actions/required-action'


def parameters_at(url, endpoint, h):
    u = urlsplit(url)
    h.need(isinstance(url, str) and url.split('?', 1)[0] == endpoint and not u.fragment and
           not re.search(r'[\x00-\x20\x7f\\]', url), 'Foreign native endpoint')
    q = parse_qs(u.query, strict_parsing=True, keep_blank_values=True, max_num_fields=24)
    h.need(all(len(v) == 1 and v[0] for v in q.values()), 'Ambiguous native query')
    return {k: v[0] for k, v in q.items()}


EDGE_CALLBACK = 'https://keycloak-auth.datamancy.net/oauth2/callback'
AUTHORIZATION = 'https://auth.datamancy.net/realms/p0v3/protocol/openid-connect/auth'
STATUS = 'https://onboarding.datamancy.net/status'


def check_authorization(url, onboarding, h):
    q = parameters_at(url, AUTHORIZATION, h)
    client, redirect = ('p0v3-edge', EDGE_CALLBACK) if onboarding else ('account-console', ACCOUNT)
    if onboarding:
        h.need(q.get('state') and sorted(q.get('scope', '').split()) == ['email', 'groups', 'openid', 'profile'],
               'Expected selected edge authorization')
    h.need(not {'request', 'request_uri', 'kc_action'}.intersection(q) and
           q.get('client_id') == client and q.get('redirect_uri') == redirect and
           q.get('response_type') == 'code' and q.get('code_challenge_method') == 'S256' and
           re.fullmatch(r'[A-Za-z0-9_-]{43}', q.get('code_challenge', '')), 'Expected selected client and S256')
    return q.get('state')


def credential_form(page, selector, onboarding, h):
    form = page.locator(selector)
    form.wait_for(state='visible', timeout=20000)
    action, method = form.evaluate('f => [f.action, f.method]')
    q = parameters_at(action, 'https://auth.datamancy.net/realms/p0v3/login-actions/authenticate', h)
    h.need(page.url.split('?', 1)[0] in {AUTHORIZATION, action.split('?', 1)[0]} and
           method == 'post' and q.get('client_id') == ('p0v3-edge' if onboarding else 'account-console') and
           q.get('tab_id') and q.get('session_code') and q.get('execution'), 'Wrong native sign-in form')
    return form


def native_submit(form, h):
    submit = form.locator('input[type=submit]:visible, button[type=submit]:visible')
    h.need(submit.evaluate("b => !b.hasAttribute('formaction') && !b.hasAttribute('formmethod') && "
                           "!b.hasAttribute('formtarget') && ['', '_self'].includes(b.form.target)"))
    return submit


def check_status(page, replies, state, h):
    h.need(page.url == STATUS and len(replies) == 1 and replies[0].status == 200 and
           replies[0].headers.get('content-type', '').split(';')[0] == 'application/json',
           'Missing protected status response')
    callback = replies[0].request.redirected_from
    h.need(callback is not None and callback.method == 'GET', 'Missing browser gateway return')
    params = parameters_at(callback.url, EDGE_CALLBACK, h)
    issuer = 'https://auth.datamancy.net/realms/p0v3'
    h.need(state and params.get('state') == state and params.get('code') and params.get('iss', issuer) == issuer and
           set(params) <= {'code', 'state', 'iss', 'session_state'}, 'Foreign or unsolicited gateway return')
    expected = {'identity': 'authenticated', 'requiredActions': 'native-readback-pending', 'next': ACCOUNT}

    def unique(items):
        h.need(len(dict(items)) == len(items), 'Ambiguous onboarding status')
        return dict(items)

    rendered = json.loads(page.locator('pre:visible').inner_text(), object_pairs_hook=unique)
    h.need(rendered == expected and replies[0].json() == expected, 'Not the selected onboarding status document')


def check_owner_profile(page, replies, custody, h):
    # Only observe the stock console's own profile fetch, never fetch on its behalf.
    field = page.locator('form input[name=username]:visible')
    field.wait_for(state='visible', timeout=20000)
    h.need(page.url == ACCOUNT and field.input_value() == custody['username'] and
           len(replies) == 1 and replies[0].status == 200, 'Missing original Personal Info control or response')
    profile = replies[0].json()
    h.need(profile.get('id') == custody['subject'] and profile.get('username') == custody['username'],
           'Rendered profile belongs to a different subject')


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def native_required_actions(page, directory, secret, initial, h):
    """Both actions once, in the order the selected issuer actually presents them."""
    forms = {'kc-passwd-update-form': 'UPDATE_PASSWORD', 'kc-totp-settings-form': 'CONFIGURE_TOTP'}
    seen = set()

    def destination(form, action):
        target, method = form.evaluate('f => [f.action, f.method]')
        q = parameters_at(target, REQUIRED, h)
        h.need(method == 'post' and q.get('execution') == action and
               q.get('client_id') == 'account-console' and q.get('tab_id'), 'Wrong required action')
        return q['tab_id']

    for _ in range(len(forms)):
        form = page.locator(', '.join('#' + name + ':visible' for name in forms))
        form.wait_for(state='visible', timeout=20000)
        name = form.get_attribute('id')
        h.need(name in forms and name not in seen, 'Missing or repeated required action')
        seen.add(name)
        tab = destination(form, forms[name])
        if name == 'kc-passwd-update-form':
            password = secrets.token_hex(32)
            h.need(password != initial)
            fd = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                h.need(os.write(fd, password.encode()) == len(password)); os.fsync(fd)
            finally: os.close(fd)
            sync_directory(directory)
            form.locator('input[name=password-new]').fill(password)
            form.locator('input[name=password-confirm]').fill(password)
        else:
            h.need(page.locator('#kc-totp-secret-qr-code').is_visible())
            link = page.locator('a#mode-manual')
            manual = urljoin(page.url, link.get_attribute('href'))
            q = parameters_at(manual, REQUIRED, h)
            h.need(q.get('mode') == 'manual' and q.get('tab_id') == tab and q.get('client_id') == 'account-console')
            page.goto(manual, wait_until='domcontentloaded')
            key = page.locator('#kc-totp-secret-key')
            key.wait_for(state='visible', timeout=20000)
            form = page.locator('#kc-totp-settings-form')
            h.need(page.url == manual and destination(form, forms[name]) == tab)
            seed = ''.join(key.inner_text().split()).upper()
            h.need(re.fullmatch(r'[A-Z2-7]{16,128}', seed))
            h.save_custody(directory, 'identity-browser-totp.json', {'seed': seed, 'algorithm': 'sha256'})
            sync_directory(directory)
            form.locator('input[name=totp]').fill(h.totp(seed, 'sha256'))
        native_submit(form, h).click()


def execute(request, browser_factory=None, restore_check=None):
    source = Path(__file__).resolve().with_name('keykeeper-browser.py')
    h = helper(source)
    target = request['invocation']['serviceId']
    invocation, context = request['invocation'], request['context']
    phase = invocation['binding']['phase']
    h.need(target in {'keycloak', 'identity-onboarding'} and phase in {'INSTALL', 'RESTORE'} and
           invocation['surface'] == 'WEB' and invocation['variant'] == 'BROWSER' and
           invocation['journey'] == 'workflow')
    assertions = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        assertions |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    h.need(set(invocation['requiredAssertions']) == assertions)
    url = 'https://auth.datamancy.net/' if target == 'keycloak' else 'https://onboarding.datamancy.net/'
    h.need(request['url'] == url and context['identityOrigin'] == 'https://auth.datamancy.net/')
    browser = Path(context['browserExecutable'])
    h.need(browser.is_absolute() and browser.resolve() == browser and browser.is_file() and
           h.sha(browser.read_bytes()) == context['browserSha256'])
    root = Path(request['artifactDirectory'])
    h.need(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
           (root.stat().st_mode & 0o777) == 0o700)
    custody, password, first_use = owner_browser_credentials(context, target, phase, root, h)
    oracle = request.get('sourceOracle')
    if phase == 'INSTALL':
        h.need(oracle is None)
        raw = h.private(context['sourceBundleFile'])
        h.need(h.sha(raw) == context['sourceBundleSha256'] and
               json.loads(raw)['request']['id'] == invocation['binding']['generationId'])
        oracle = {'schemaVersion': 1, 'generationId': invocation['binding']['generationId'],
                  'sourceBundleSha256': h.sha(raw), 'subject': custody['subject'], 'username': custody['username']}
        # owner_browser_credentials selected the real temporary or inherited secret.
    else:
        h.need(isinstance(oracle, dict) and oracle.get('schemaVersion') == 1 and
               oracle.get('subject') == custody['subject'] and oracle.get('username') == custody['username'] and
               oracle.get('sourceBundleSha256') == context['originalSourceBundleSha256'] and
               oracle.get('generationId') != invocation['binding']['generationId'])
        h.need(restore_check is not None and restore_check(context, invocation, oracle) ==
               {'restore-isolation': True, 'bootstrap-not-replayed': True})
    h.need(12 <= len(password) <= 256 and '\n' not in password)
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=str(browser), headless=True)
    else:
        playwright = None
    instance = None
    try:
        instance = browser_factory()
        onboarding = target == 'identity-onboarding'
        allowed = {'auth.datamancy.net', 'onboarding.datamancy.net',
                   'keycloak-auth.datamancy.net'} if onboarding else {'auth.datamancy.net'}

        def fresh_page():
            ctx = instance.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False)
            ctx.route('**/*', lambda route: route.continue_() if
                      urlsplit(route.request.url).scheme == 'https' and
                      urlsplit(route.request.url).netloc in allowed else route.abort())
            return ctx.new_page()

        page = fresh_page()
        profiles, statuses = [], []

        def observe(reply):
            if reply.request.method != 'GET' or reply.frame != page.main_frame:
                return
            if reply.url == ACCOUNT + '?userProfileMetadata=true' and reply.request.resource_type == 'fetch':
                profiles.append(reply)
            elif onboarding and reply.url == STATUS and reply.request.is_navigation_request():
                statuses.append(reply)

        page.on('response', observe)
        if onboarding:
            # Selected Caddy / redirects to gateway /oauth2/start, then Keycloak;
            # /status is authenticated JSON, NOT an invented landing-page link.
            page.goto(url, wait_until='domcontentloaded')
        else:
            page.goto(ACCOUNT, wait_until='domcontentloaded')
        page.wait_for_url(re.compile('^' + re.escape(AUTHORIZATION) + r'\?'), timeout=30000)
        state = check_authorization(page.url, onboarding, h)
        form = credential_form(page, '#kc-form-login', onboarding, h)
        submit = native_submit(form, h)
        form.locator('input[name=username]').fill(custody['username'])
        form.locator('input[name=password]').fill(password)
        submit.click()
        if first_use:
            # The original owner UI, not the future native test user, issues these
            # actual first-use credentials. Persist the proposed new secret before
            # sending UPDATE_PASSWORD; the case intent was already fsynced by main.
            secret = Path(context['newPasswordFile'])
            directory = Path(context['custodyDirectory'])
            h.need(secret.parent == directory and secret.name == (
                   'identity-operator-password.txt' if target == 'keycloak' else 'identity-onboarding-password.txt') and
                   directory.is_absolute() and directory.resolve() == directory and
                   directory.stat().st_uid == os.getuid() and
                   (directory.stat().st_mode & 0o777) == 0o700 and not secret.exists())
            native_required_actions(page, directory, secret, password, h)
        else:
            enrolled = json.loads(h.private(context['originalTotpFile']))
            form = credential_form(page, '#kc-otp-login-form', onboarding, h)
            submit = native_submit(form, h)
            form.locator('input[name=otp]').fill(h.totp(enrolled['seed'], enrolled['algorithm']))
            submit.click()
        if onboarding:
            page.wait_for_url(re.compile(r'^https://onboarding\.datamancy\.net/status$'), timeout=30000)
            check_status(page, statuses, state, h)
            page.goto(ACCOUNT, wait_until='domcontentloaded')
        page.wait_for_url(ACCOUNT, timeout=30000)
        check_owner_profile(page, profiles, custody, h)
        # Challenge the protected route itself in a fresh, equally confined context.
        denied = fresh_page()
        denied.goto(STATUS if onboarding else ACCOUNT, wait_until='domcontentloaded')
        denied.wait_for_url(re.compile('^' + re.escape(AUTHORIZATION) + r'\?'), timeout=30000)
        check_authorization(denied.url, onboarding, h)
        username = credential_form(denied, '#kc-form-login', onboarding, h).locator('input[name=username]')
        h.need(username.is_visible() and username.input_value() == '' and
               custody['username'].lower() not in denied.locator('body').inner_text().lower(),
               'Anonymous context exposed recovered account')
        # Retain only the outcomes of the two actual DOM checks, never a screen or page body.
        proof = root / 'identity-browser-ui.json'
        h.save(proof, {'invocationId': invocation['invocationId'], 'originalOwnerVisible': True,
                       'anonymousLoginRequired': True, 'anonymousOwnerVisible': False})
        return {key: True for key in assertions}, oracle, proof
    finally:
        if instance is not None:
            instance.close()
        if playwright is not None:
            playwright.stop()


def execute_appliance_browser(*args):
    # Distinct topology: only the local VM owner can originate these phases, not a C1/QClient context.
    import runpy
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](*args)


def main(target):
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result')
    parser.add_argument('--operator-authorize', action='store_true')
    args = parser.parse_args()
    try:
        h = helper(Path(__file__).resolve().with_name('keykeeper-browser.py'))
        request = json.loads(h.private(args.request))
        if args.operator_authorize:
            h.need(target == 'keycloak' and args.result is None and
                   set(request) == {'schemaVersion', 'context', 'authorizationUrl'} and
                   request['schemaVersion'] == 1, 'Only fixed private controller operator UI is permitted')
            callback = operator_authorize(request['context'], request['authorizationUrl'])
            h.save_custody(request['context']['operatorCustodyDirectory'], 'identity-operator-callback.json',
                           {'redirectUrl': callback})
            return
        h.need(args.result is not None and request['invocation']['serviceId'] == target)
        root = Path(request['artifactDirectory'])
        h.need(Path(args.result).parent == root and not Path(args.result).exists())
        h.save(root / 'identity-browser-intent.json', {'invocationId': request['invocation']['invocationId'],
                                                       'requestSha256': h.sha(h.private(args.request))})
        sync = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try: os.fsync(sync)
        finally: os.close(sync)
        restore_check = None
        if request['invocation']['binding']['phase'] == 'RESTORE':
            from d05_identity_common import restore_admission
            restore_check = restore_admission
        assertions, oracle, proof = execute(request, restore_check=restore_check)
        artifacts = {'identity-browser-intent.json': h.sha(h.private(root / 'identity-browser-intent.json')),
                     proof.name: h.sha(h.private(proof))}
        h.save(args.result, {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
                             'assertions': assertions, 'oracle': oracle, 'artifacts': artifacts})
    except (Exception, KeyboardInterrupt):
        print('Keycloak browser journey failed; retain original identity custody and no replay', file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == '__main__':
    main('keycloak')

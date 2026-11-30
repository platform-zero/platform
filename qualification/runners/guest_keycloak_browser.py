#!/usr/bin/env python3
"""Trusted-host Chromium witness for a disposable commissioned P0 guest only.

Run as the fixture owner (not root) in an already prepared loopback-only host
network namespace. The controller supplies a dedicated 127.0.0.1:443 raw TLS
forwarder to the selected guest's private ingress. The transport worker runs
separately; this program does not create a VM, netns, tunnel or policy.
Use Python 3.11+ with -IB, existing Node Playwright 1.48+, and the actual
sandbox-capable Chromium ELF; the host also needs ip, OpenSSL and NSS certutil.

Use the same canonical, owner-only 0700 fixture directory in all three phases.
All files below must be owner-only regular single-link files, mode 0400 or 0600.
  site.json: {"schemaVersion":1,"disposable":true,"ownerLogin":"labowner",
              "ownerEmail":"labowner@p0.invalid","subject":"<original Keycloak UUIDv4>",
              "caSha256":"<PEM byte SHA256>"}
  identity-ca.pem: exactly the selected guest ingress CA, one PEM certificate.
  initial.txt (first-use only): exact guest owner-access keycloak output.
  replacement.txt: 64 lowercase hex characters and LF; a fresh disposable password.
The controller must verify the disposable commissioning policy, original
subject and CA custody independently; site.json is its protected projection.
Keep the TLS forwarder exclusively bound to the selected guest for each run.

Outputs: <phase>.intent.json, <phase>.result.json and (first use only)
  enrolled-totp.json. Success is exit 0 with a durable result, not stdout.
Never delete/recreate first-use intent or retry on uncertain failure. The
controller must retain it even after failure, and discard the disposable guest
if necessary. Boot/restore provenance and lack of recommissioning belong to the
controller; these results witness fresh browser sign-in, not VM lifecycle.
"""
import argparse
from contextlib import contextmanager, nullcontext
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from urllib.parse import urlsplit

HOST = 'auth.p0.home.arpa'
ORIGIN = 'https://' + HOST
REALM = '/realms/p0v3'
ISSUER = ORIGIN + REALM
OIDC = ISSUER + '/protocol/openid-connect/'
USERINFO = OIDC + 'userinfo'
DISCOVERY = ISSUER + '/.well-known/openid-configuration'
LOGIN = 'labowner'
EMAIL = 'labowner@p0.invalid'
PHASES = ('first-use', 'reboot', 'restore')
HEX = r'[a-f0-9]{64}'
UUID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
SEED = r'[A-Z2-7]{16,128}'
HELPER_SHA = '228092a50b25ac2868c3b38b8e581bcd30225a29654cd4b15a7c892f26de2045'
MAX_JSON = 64 * 1024
BROWSER_FAILURE_STAGES = {
    'otp-input': 'native TOTP input',
    'enroll-submit': 'native TOTP enrollment submit',
    'password-submit': 'native required password change submit',
    'remaining-action': 'native required action after TOTP enrollment submit',
    'otp-submit': 'native TOTP sign-in submit',
    'token-exchange': 'native account-console token response wait',
    'token-status': 'native account-console token response status',
    'account-return': 'native account-console return URL',
    'token-body': 'native account-console bearer response',
    'owner-close': 'native owner context close',
    'anonymous-login': 'untouched account-console login required',
    'anonymous-field': 'untouched login username empty',
    'browser-close': 'native browser shutdown',
}


# Never persist a response body, description, request parameters or arbitrary server text.
TOKEN_STATUSES = (400, 401, 403, 429, 500, 502, 503, 504)
TOKEN_ERRORS = ('invalid_request', 'invalid_client', 'invalid_grant', 'unauthorized_client',
                'unsupported_grant_type', 'invalid_scope', 'server_error', 'unknown_error', 'other')


def failure_label(packet, fallback):
    if set(packet) == {'tokenStatus', 'oauthError'}:
        status, error = packet['tokenStatus'], packet['oauthError']
        if type(status) is int and status in TOKEN_STATUSES and error in TOKEN_ERRORS:
            return f'native account-console token response {status} {error}'
    if set(packet) == {'failureStage'} and isinstance(packet['failureStage'], str):
        return BROWSER_FAILURE_STAGES.get(packet['failureStage'], fallback)
    return fallback


def require(test):
    if not test:
        raise RuntimeError('guest Keycloak contract refused')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def browser_helper():
    # Reuse the reviewed Keykeeper TOTP and exclusive-write implementation.
    # Execute the exact verified source, without loading/writing checkout pyc.
    source = Path(__file__).resolve().with_name('keykeeper-browser.py')
    require(not source.is_symlink())
    raw = source.read_bytes()
    require(sha(raw) == HELPER_SHA)
    module = ModuleType('guest_keycloak_keykeeper_helper')
    exec(compile(raw, str(source), 'exec'), module.__dict__)
    return module


@contextmanager
def fixture(path):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        require(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def private(fd, name):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd), 'rb') as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1 and
                stat.S_IMODE(st.st_mode) in (0o400, 0o600) and 0 < st.st_size <= MAX_JSON)
        raw = stream.read(MAX_JSON + 1)
        require(len(raw) == st.st_size)
        return raw


def absent(fd, *names):
    for name in names:
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise RuntimeError('guest Keycloak attempt already exists')


def read_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def site_inputs(fd):
    site = read_json(private(fd, 'site.json'))
    require(set(site) == {'schemaVersion', 'disposable', 'ownerLogin', 'ownerEmail',
                          'subject', 'caSha256'} and
            type(site['schemaVersion']) is int and site['schemaVersion'] == 1 and
            site['disposable'] is True and site['ownerLogin'] == LOGIN and site['ownerEmail'] == EMAIL and
            re.fullmatch(UUID, site['subject']))
    ca = private(fd, 'identity-ca.pem')
    require(sha(ca) == site['caSha256'] and re.fullmatch(
        rb'-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----\r?\n?', ca))
    return site, ca


def intent_for(site, phase, account_ui=False):
    return {'schemaVersion': 1, 'phase': phase, 'issuer': ISSUER,
            **{key: site[key] for key in ('subject', 'ownerLogin', 'ownerEmail', 'caSha256')},
            **({'accountUiReadback': True} if account_ui else {})}


def result_for(intent, intent_sha):
    first = intent['phase'] == 'first-use'
    return {**intent, 'intentSha256': intent_sha, 'evidence': 'native-chromium',
            'checks': {'tlsSiteCa': True, 'credentialedUserinfo': True, 'anonymousUserinfoDenied': True,
                       'anonymousLoginRequired': True,
                       **({'ownerAccountUiRendered': True, 'anonymousAccountUiDenied': True}
                          if intent.get('accountUiReadback') is True else {}),
                       **({'requiredPasswordChange': True, 'nativeTotpEnrollment': True} if first else
                          {'freshPasswordAndTotpSignIn': True})}}


def credentials(fd, site, phase, account_ui=False):
    absent(fd, phase + '.intent.json', phase + '.result.json')
    password = private(fd, 'replacement.txt').decode('ascii')
    require(re.fullmatch(HEX + '\n', password))
    password = password[:-1]
    if phase == 'first-use':
        absent(fd, 'enrolled-totp.json')
        raw = private(fd, 'initial.txt').decode('ascii')
        initial = re.fullmatch(rf'login={LOGIN}\ninitial-password=({HEX})\n', raw)
        require(initial and initial[1] != password)
        return initial[1], password, None
    # Never load the retired credential on reboot/restore. Require the original
    # successful witness, not just the existence of password and TOTP files.
    original = intent_for(site, 'first-use', account_ui)
    raw = private(fd, 'first-use.intent.json')
    require(read_json(raw) == original and
            read_json(private(fd, 'first-use.result.json')) == result_for(original, sha(raw)))
    totp = read_json(private(fd, 'enrolled-totp.json'))
    require(set(totp) == {'seed', 'firstUseIntentSha256'} and
            totp['firstUseIntentSha256'] == sha(raw) and re.fullmatch(SEED, totp['seed']))
    return password, None, totp['seed']


def save(helper, root, fd, name, payload):
    digest = helper.save(root / name, payload)
    os.fsync(fd)
    return digest


def local_command(*args):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=30).stdout


def loopback_only(links):
    return (len(links) == 1 and links[0]['ifname'] == 'lo' and
            {'LOOPBACK', 'UP'} <= set(links[0]['flags']))


def bind_namespace():
    require(os.getuid() != 0 and os.getuid() == os.geteuid() and
            loopback_only(read_json(local_command('/usr/bin/ip', '-j', 'link', 'show'))))


@contextmanager
def isolated_environment(scratch):
    saved = os.environ.copy()
    names = ('home', 'config', 'cache', 'data', 'runtime', 'tmp')
    home, config, cache, data, runtime, tmp = (scratch / name for name in names)
    for directory in (home, config, cache, data, runtime, tmp):
        directory.mkdir(mode=0o700)
    os.environ.clear()
    os.environ.update(PATH='/usr/bin:/bin', LANG='C.UTF-8', HOME=str(home),
                      XDG_CONFIG_HOME=str(config), XDG_CACHE_HOME=str(cache), XDG_DATA_HOME=str(data),
                      XDG_RUNTIME_DIR=str(runtime), TMPDIR=str(tmp),
                      DBUS_SESSION_BUS_ADDRESS=f'unix:path={runtime}/no-session-bus',
                      DBUS_SYSTEM_BUS_ADDRESS=f'unix:path={runtime}/no-system-bus',
                      PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD='1')
    try:
        yield (home / '.pki/nssdb', data / 'pki/nssdb', home / '.local/share/pki/nssdb')
    finally:
        os.environ.clear()
        os.environ.update(saved)


def trust_context(ca_path):
    constraints = local_command('/usr/bin/openssl', 'x509', '-in', ca_path, '-noout', '-ext', 'basicConstraints')
    require(b'CA:TRUE' in constraints)
    local_command('/usr/bin/openssl', 'verify', '-check_ss_sig', '-trusted', ca_path, ca_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(ca_path))
    require(context.cert_store_stats() == {'x509': 1, 'crl': 0, 'x509_ca': 1})
    return context


class TunnelConnection(http.client.HTTPConnection):
    """Loopback dial only; SNI and HTTP authority remain the private issuer."""

    default_port = 443

    def __init__(self, trust):
        super().__init__(HOST, port=443, timeout=10)
        self.trust = trust

    def connect(self):
        with socket.create_connection(('127.0.0.1', 443), timeout=self.timeout) as sock:
            self.sock = self.trust.wrap_socket(sock, server_hostname=HOST)


def native_get(trust, endpoint, bearer=None):
    require(endpoint in (DISCOVERY, USERINFO))
    headers = {'Accept': 'application/json', 'Connection': 'close'}
    if bearer is not None:
        require(endpoint == USERINFO and re.fullmatch(r'[A-Za-z0-9_.-]{16,32768}', bearer))
        headers['Authorization'] = 'Bearer ' + bearer
    connection = TunnelConnection(trust)
    try:
        connection.request('GET', urlsplit(endpoint).path, headers=headers)
        with connection.getresponse() as response:
            data = response.read(MAX_JSON + 1)
            require(len(data) <= MAX_JSON)
            if response.status == 200:
                require(response.headers.get_content_type() == 'application/json')
            return response.status, data
    finally:
        connection.close()


def issuer_discovery(trust):
    status, data = native_get(trust, DISCOVERY)
    require(status == 200)
    config = read_json(data)
    require(all(config.get(key) == value for key, value in {
        'issuer': ISSUER, 'authorization_endpoint': OIDC + 'auth',
        'token_endpoint': OIDC + 'token', 'userinfo_endpoint': USERINFO,
    }.items()))


def readback(trust, site, bearer, stage=None):
    if stage is None:
        stage = ['']
    # One request per principal. Persist only a fixed failing predicate, never
    # the UserInfo document, identity fields, error description or bearer.
    stage[0] = 'owner UserInfo HTTPS response'
    status, raw = native_get(trust, USERINFO, bearer)
    if status != 200 and status in TOKEN_STATUSES:
        stage[0] = f'owner UserInfo HTTP {status}'
    require(status == 200)
    stage[0] = 'owner UserInfo JSON object'
    info = read_json(raw)
    require(isinstance(info, dict))
    for key, value, label in (('sub', site['subject'], 'subject'), ('preferred_username', LOGIN, 'username'),
                              ('email', EMAIL, 'email')):
        stage[0] = f'owner UserInfo {label} absent' if key not in info else f'owner UserInfo {label} mismatch'
        require(info.get(key) == value)
    stage[0] = 'anonymous UserInfo HTTPS response'
    status, raw = native_get(trust, USERINFO)
    stage[0] = 'anonymous UserInfo denial status'
    require(status in (401, 403))
    stage[0] = 'anonymous UserInfo identity disclosure'
    require(all(value.encode() not in raw for value in (site['subject'], LOGIN, EMAIL)))


def empty_nss(databases):
    # Create empty, isolated trust databases before testing the untrusted connection.
    for db in databases:
        db.mkdir(mode=0o700, parents=True, exist_ok=True)
        local_command('/usr/bin/certutil', '-N', '-d', f'sql:{db}', '--empty-password')


def install_ca(databases, ca_path):
    for db in databases:
        local_command('/usr/bin/certutil', '-A', '-d', f'sql:{db}', '-n', 'disposable-p0-site',
                      '-t', 'C,,', '-i', ca_path)


# Use the already installed Node Playwright, without npm/dependency downloads.
# The fixed native selectors/actions follow keycloak-browser.py. Node receives
# credentials via a private inherited pipe and never writes a trace/profile export.
# Require the actual account console to start S256 before filling any credential;
# an account page or a code flow without PKCE is not this client journey.
ACCOUNT_QUERY_GUARD = r'''
function accountQuery(q, account) {
    const only = (name, value) => q.getAll(name).length === 1 && q.get(name) === value;
    const challenges = q.getAll('code_challenge');
    return only('client_id', 'account-console') && only('response_type', 'code') &&
        only('redirect_uri', account) && only('code_challenge_method', 'S256') &&
        challenges.length === 1 && /^[A-Za-z0-9_-]{43}$/.test(challenges[0]);
}
'''
ACCOUNT_DOM = r'''
// Evaluate only fixed predicates on the live DOM. No values leave the page.
function ownerProfile({account, username, email}) {
    const visible = el => el.getBoundingClientRect().width > 0 &&
        el.getBoundingClientRect().height > 0 && getComputedStyle(el).visibility === 'visible';
    return location.href === account && !!document.querySelector('[data-testid="page-heading"]') &&
        [...document.forms].some(form => [['username', username], ['email', email]].every(([name, value]) => {
            const fields = form.querySelectorAll(`input[name="${name}"]:not([type="hidden"])`);
            return fields.length === 1 && visible(fields[0]) && fields[0].value === value;
        }));
}
function anonymousDisclosure({username, email}) {
    const text = document.body.innerText.toLowerCase();
    return [username, email].some(value => text.includes(value.toLowerCase()) ||
        [...document.querySelectorAll('input')].some(input => input.value.toLowerCase().includes(value.toLowerCase())));
}
'''
ACCOUNT_UI_OUTCOMES = {
    'rendered': 'native account UI rendered',
    'profile-401': 'native account profile API unauthorized',
    'profile-403': 'native account profile API forbidden',
    'not-rendered': 'native account UI original controls not rendered',
}
BROWSER_DRIVER = r'''
'use strict';
const [modulePath, binary, mode, issuer] = process.argv.slice(1);
const { chromium } = require(modulePath);
const { createInterface } = require('node:readline');
const input = createInterface({input: process.stdin})[Symbol.asyncIterator]();
const realm = new URL(issuer);
const account = issuer + '/account/';
const oidc = issuer + '/protocol/openid-connect/';
const submit = 'input[type=submit], button[type=submit]';
const need = (value) => { if (!value) throw new Error('browser contract refused'); };
// The parent aborts without persisting this packet unless its ID is allowlisted.
let failureStage;
const emit = (value) => process.stdout.write(JSON.stringify(value) + '\n');
const receive = async () => JSON.parse((await input.next()).value);
const only = (query, name, value) => query.getAll(name).length === 1 && query.get(name) === value;
function permitted(url) {
    const parsed = new URL(url);
    return parsed.origin === realm.origin && !parsed.username && !parsed.password &&
        (parsed.pathname.startsWith(realm.pathname + '/') || parsed.pathname.startsWith('/resources/'));
}
async function context(browser) {
    const ctx = await browser.newContext({ignoreHTTPSErrors: false, serviceWorkers: 'block', acceptDownloads: false});
    ctx.setDefaultTimeout(20000);
    await ctx.route('**/*', route => permitted(route.request().url()) ? route.continue() : route.abort());
    await ctx.routeWebSocket('**/*', socket => socket.close());
    return ctx;
}
// This driver starts only the stock account console. Bind continuations to the
// native login form's tab, never to a client/tab supplied by a credential packet.
function accountAction(url, action, execution, tab) {
    const target = new URL(url), q = target.searchParams, actualTab = q.get('tab_id');
    need(permitted(url) && !target.hash && target.pathname === realm.pathname + '/login-actions/' + action &&
        only(q, 'client_id', 'account-console') && actualTab && only(q, 'tab_id', actualTab) &&
        (tab === undefined || actualTab === tab) && (execution === undefined || only(q, 'execution', execution)));
    return actualTab;
}
async function formFor(page, selector, action, execution, tab) {
    const form = page.locator(selector);
    await form.waitFor({state: 'visible'});
    const destination = () => form.evaluate((f, selector) => {
        const b = f.querySelector(selector);
        return b && b.form === f && ['', '_self'].includes(f.target) &&
            !['formaction', 'formmethod', 'formtarget'].some(k => b.hasAttribute(k)) ? [f.action, f.method] : [];
    }, submit);
    const doc = page.url(), [url, method] = await destination();
    need(permitted(doc) && method === 'post');
    const boundTab = accountAction(url, action, execution, tab);
    return {form, tab: boundTab, async click() {
        // Recheck after field fill / custody waits, immediately before the single native click.
        const [current, method] = await destination();
        need(page.url() === doc && current === url && method === 'post');
        await form.locator(submit).first().click();
    }};
}
async function manualEnrollment(page, tab) {
    const manual = page.locator('a#mode-manual');
    const target = new URL(await manual.getAttribute('href'), page.url());
    accountAction(target.href, 'required-action', 'CONFIGURE_TOTP', tab);
    need(only(target.searchParams, 'mode', 'manual'));
    await manual.click();
    const key = page.locator('#kc-totp-secret-key');
    await key.waitFor({state: 'visible'});
    need(page.url() === target.href);
    const bound = await formFor(page, '#kc-totp-settings-form', 'required-action', 'CONFIGURE_TOTP', tab);
    const seed = (await key.innerText()).replace(/\s+/g, '').toUpperCase();
    need(/^[A-Z2-7]{16,128}$/.test(seed));
    return {bound, seed};
}
''' + ACCOUNT_QUERY_GUARD + ACCOUNT_DOM + r'''
async function loginForm(page) {
    await page.goto(account, {waitUntil: 'domcontentloaded', timeout: 30000});
    await page.waitForURL(url => permitted(url.href) && url.pathname === new URL(oidc + 'auth').pathname,
        {timeout: 30000});
    const q = new URL(page.url()).searchParams;
    need(accountQuery(q, account));
    return formFor(page, '#kc-form-login', 'authenticate');
}
async function run() {
    const browser = await chromium.launch({executablePath: binary, headless: true, chromiumSandbox: true,
        args: ['--no-proxy-server', '--disable-quic',
            '--host-resolver-rules=MAP ' + realm.hostname + ' 127.0.0.1, MAP * ~NOTFOUND']});
    try {
        const ctx = await context(browser);
        const page = await ctx.newPage();
        if (mode === 'untrusted') {
            // Prove this guest is not already trusted by a browser/machine root.
            try { await page.goto(account, {waitUntil: 'domcontentloaded', timeout: 15000}); }
            catch (error) {
                need(String(error.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));
                return {untrusted: true};
            }
            throw new Error('unexpected prior Chromium trust');
        }
        need(mode === 'login');
        const {username, password, replacement, email, verifyDelivery} = await receive();
        const dom = {account, username, email};
        let profileStatus;
        if (email !== undefined) page.on('response', response => {
            const url = new URL(response.url());
            if (url.origin === realm.origin && url.pathname === new URL(account).pathname &&
                only(url.searchParams, 'userProfileMetadata', 'true') && response.request().method() === 'GET' &&
                response.request().resourceType() === 'fetch') profileStatus = response.status();
        });
        let bound = await loginForm(page);
        const tab = bound.tab;
        await bound.form.locator('input[name=username]').fill(username);
        await bound.form.locator('input[name=password]').fill(password);
        await bound.click();
        async function otpInput(f, field, message) {
            failureStage = 'otp-input';
            emit(message);
            // Parent will not send an enrollment OTP until the native seed is durable.
            const {otp} = await receive();
            need(/^[0-9]{6}$/.test(otp));
            await f.locator('input[name=' + field + ']').fill(otp);
        }
        let submitStage = 'otp-submit';
        if (replacement !== null) {
            // The realm decides required-action priority. Require each native form exactly once;
            // never repeat a POST if a validation error redisplays a consumed action.
            const seen = new Set();
            for (let step = 0; step < 2; ++step) {
                const next = page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');
                await next.waitFor({state: 'visible'});
                const id = await next.getAttribute('id');
                need(!seen.has(id)); seen.add(id);
                if (id === 'kc-passwd-update-form') {
                    submitStage = 'password-submit';
                    bound = await formFor(page, '#' + id, 'required-action', 'UPDATE_PASSWORD', tab);
                    await bound.form.locator('input[name=password-new]').fill(replacement);
                    await bound.form.locator('input[name=password-confirm]').fill(replacement);
                } else {
                    need(id === 'kc-totp-settings-form');
                    bound = await formFor(page, '#' + id, 'required-action', 'CONFIGURE_TOTP', tab);
                    need(await page.locator('#kc-totp-secret-qr-code').isVisible());
                    // Keycloak 26.8.1's hidden totpSecret is NOT the authenticator's
                    // Base32 entry key. Follow its native manual setup link and read the
                    // same visible key offered to a human who cannot scan the QR code.
                    const manual = await manualEnrollment(page, tab);
                    bound = manual.bound;
                    await otpInput(bound.form, 'totp', {seed: manual.seed});
                    submitStage = 'enroll-submit';
                }
                if (step === 0) {
                    failureStage = submitStage;
                    await bound.click();
                    if (submitStage === 'enroll-submit') failureStage = 'remaining-action';
                }
            }
        } else {
            bound = await formFor(page, '#kc-otp-login-form', 'authenticate', undefined, tab);
            await otpInput(bound.form, 'otp', {otpPrompt: true});
        }
        // The stock account console redeems its own authorization code.
        failureStage = submitStage;
        let link;
        if (verifyDelivery) {
            need(replacement !== null && email !== undefined);
            await bound.click();
            const at = new URL(page.url());
            need(permitted(at.href) && at.pathname === realm.pathname + '/login-actions/required-action');
            await page.getByRole('heading', {name: 'Email verification', exact: true}).waitFor({state: 'visible'});
            await page.locator('p.instruction').filter({hasText: 'has been sent to your address ' + email}).waitFor({state: 'visible'});
            // No resend, no replay of the last required-action POST.
            emit({verificationPrompt: true});
            ({link} = await receive());
            const target = new URL(link);
            need(permitted(target.href) && target.pathname === realm.pathname + '/login-actions/action-token' &&
                target.searchParams.getAll('key').length === 1 && !target.hash);
        }
        const [reply] = await Promise.all([
            page.waitForResponse(r => r.url() === oidc + 'token' && r.request().method() === 'POST', {timeout: 30000}),
            (verifyDelivery ? page.goto(link, {waitUntil: 'domcontentloaded'}) : bound.click())
                .then(() => { failureStage = 'token-exchange'; })
        ]);
        failureStage = 'token-status';
        if (reply.status() !== 200) {
            // Only classify a bounded OAuth error on the very same POST. Never replay it.
            let oauthError = 'other';
            const length = Number(reply.headers()['content-length']);
            if (length > 0 && length <= 4096 && reply.headers()['content-type']?.startsWith('application/json')) {
                const error = await reply.json().catch(() => ({}));
                if (['invalid_request', 'invalid_client', 'invalid_grant', 'unauthorized_client',
                     'unsupported_grant_type', 'invalid_scope', 'server_error', 'unknown_error'].includes(error?.error))
                    oauthError = error.error;
            }
            return {tokenStatus: reply.status(), oauthError};
        }
        failureStage = 'account-return';
        await page.waitForURL(url => url.href.split('#', 1)[0] === account, {timeout: 30000});
        failureStage = 'token-body';
        const token = await reply.json();
        need(token.token_type.toLowerCase() === 'bearer' && typeof token.access_token === 'string');
        let ownerUi;
        if (email !== undefined) {
            // Do not navigate elsewhere, fetch a substitute profile or retry authentication.
            const rendered = await page.waitForFunction(ownerProfile, dom, {timeout: 12000})
                .then(handle => handle.dispose().then(() => true), () => false);
            ownerUi = rendered && profileStatus === 200 ? 'rendered' :
                profileStatus === 401 ? 'profile-401' : profileStatus === 403 ? 'profile-403' : 'not-rendered';
        }
        failureStage = 'owner-close';
        await ctx.close();
        failureStage = 'anonymous-login';
        const anonymous = await context(browser);
        const anonymousPage = await anonymous.newPage();
        const denied = await loginForm(anonymousPage);
        failureStage = 'anonymous-field';
        need(await denied.form.locator('input[name=username]').inputValue() === '');
        const anonymousUi = email === undefined ? undefined :
            await anonymousPage.evaluate(anonymousDisclosure, dom) ? 'disclosed' : 'denied';
        await anonymous.close();
        failureStage = 'browser-close';
        return {bearer: token.access_token, ownerUi, anonymousUi};
    } finally {
        await browser.close();
    }
}
run().then(value => {
    process.stdout.write(JSON.stringify(value) + '\n', () => process.exit(0));
}).catch(() => {
    if (mode === 'login' && failureStage !== undefined) {
        // Do not serialize an exception, URL, form field, or response.
        process.stdout.write(JSON.stringify({failureStage}) + '\n', () => process.exit(1));
    } else process.exit(1);
});
'''


class BrowserPipe:
    def __init__(self, process):
        self.process = process
        self.pending = b''

    def send(self, payload):
        self.process.stdin.write(json.dumps(payload).encode() + b'\n')
        self.process.stdin.flush()

    def receive(self, timeout):
        deadline = time.monotonic() + timeout
        while b'\n' not in self.pending:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([self.process.stdout], [], [], remaining)[0])
            chunk = os.read(self.process.stdout.fileno(), 4096)
            require(chunk and len(self.pending) + len(chunk) <= MAX_JSON)
            self.pending += chunk
        line, self.pending = self.pending.split(b'\n', 1)
        payload = read_json(line)
        require(type(payload) is dict)
        return payload


@contextmanager
def browser_pipe(module, browser, mode):
    with subprocess.Popen(['/usr/bin/node', '-e', BROWSER_DRIVER, '--', module, browser, mode, ISSUER],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True) as process:
        pipe = BrowserPipe(process)
        try:
            yield pipe
            process.stdin.close()
            require(process.wait(timeout=10) == 0 and not pipe.pending and
                    select.select([process.stdout], [], [], 1)[0] and not os.read(process.stdout.fileno(), 1))
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise


def browser_journey(module, browser, helper, password, replacement, seed, preserve_seed, stage, account_ui=False, delivery=None):
    with browser_pipe(module, browser, 'login') as pipe:
        pipe.send({'username': LOGIN, 'password': password, 'replacement': replacement,
                   **({'email': EMAIL} if account_ui else {}), **({'verifyDelivery': True} if delivery else {})})
        prompt = pipe.receive(timeout=130)
        if replacement is not None:
            stage[0] = 'TOTP custody'
            require(set(prompt) == {'seed'} and re.fullmatch(SEED, prompt['seed']))
            seed = prompt['seed']
            preserve_seed(seed)
        else:
            require(prompt == {'otpPrompt': True})
        stage[0] = 'local authenticator code'
        code = helper.totp(seed, 'sha256')
        stage[0] = 'local authenticator handoff'
        pipe.send({'otp': code})
        stage[0] = 'native TOTP and anonymous browser denial'
        result = pipe.receive(timeout=125)
        if delivery:
            stage[0] = 'private owner verification prompt'
            require(result == {'verificationPrompt': True})
            stage[0] = 'private owner verification message'
            pipe.send({'link': delivery()})
            stage[0] = 'private owner verification return'
            result = pipe.receive(timeout=125)
        stage[0] = failure_label(result, stage[0])
        expected = {'bearer', 'ownerUi', 'anonymousUi'} if account_ui else {'bearer'}
        require(set(result) == expected and isinstance(result['bearer'], str))
        if account_ui:
            require(isinstance(result['ownerUi'], str) and result['ownerUi'] in ACCOUNT_UI_OUTCOMES and
                    result['anonymousUi'] in ('denied', 'disclosed'))
        return result


def require_account_ui(result, stage):
    stage[0] = 'native anonymous account UI identity disclosure'
    require(result['anonymousUi'] == 'denied')
    stage[0] = ACCOUNT_UI_OUTCOMES[result['ownerUi']]
    require(result['ownerUi'] == 'rendered')


def execute(root, fd, phase, browser, browser_sha, module, stage, account_ui=False, verify_delivery=False):
    stage[0] = 'fixture'
    site, ca = site_inputs(fd)
    creds = credentials(fd, site, phase, account_ui)
    require(browser.is_absolute() and browser.resolve(strict=True) == browser and browser.is_file() and
            re.fullmatch(HEX, browser_sha) and os.access(browser, os.X_OK))
    with browser.open('rb') as stream:
        require(stream.read(4) == b'\x7fELF')  # not a shell wrapper sourcing host settings
        stream.seek(0)
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == browser_sha)
    helper = browser_helper()
    intent = intent_for(site, phase, account_ui)
    # Profiles, NSS and short Chromium sockets live on the transport's private /tmp tmpfs.
    # Only the fixture, original intent, credentials and results belong on durable storage.
    with tempfile.TemporaryDirectory(prefix='p0b-', dir='/tmp') as temp:
        scratch = Path(temp)
        with isolated_environment(scratch) as databases:
            stage[0] = 'namespace/dependencies'
            bind_namespace()
            require(module.is_absolute() and module.resolve(strict=True) == module and module.is_dir())
            local_command('/usr/bin/node', '-e',
                          'const p=process.argv[1], [major,minor]=require(p+"/package.json").version.split(".").map(Number);'
                          'if (!(major>1 || (major===1 && minor>=48)) || !require(p).chromium) process.exit(1);',
                          '--', module)

            stage[0] = 'trust preparation'
            ca_path = scratch / 'ca.pem'
            ca_path.write_bytes(ca)
            trust = trust_context(ca_path)
            stage[0] = 'intent'
            intent_sha = save(helper, root, fd, phase + '.intent.json', intent)
            stage[0] = 'private issuer discovery'
            issuer_discovery(trust)
            stage[0] = 'Chromium sandbox/untrusted CA probe'
            empty_nss(databases)
            with browser_pipe(module, browser, 'untrusted') as pipe:
                require(pipe.receive(timeout=40) == {'untrusted': True})
            stage[0] = 'Chromium CA setup'
            install_ca(databases, ca_path)

            def preserve(seed):
                require(phase == 'first-use')
                save(helper, root, fd, 'enrolled-totp.json',
                     {'seed': seed, 'firstUseIntentSha256': intent_sha})

            box = nullcontext()
            if verify_delivery:
                require(account_ui and phase == 'first-use')
                stage[0] = 'private owner mailbox admission'
                source = Path(__file__).resolve().with_name('guest_owner_mail.py')
                require(source.resolve(strict=True) == source)
                code = source.read_bytes(); require(sha(code) == '3cd8091436c11be328c83acd606fb0e4ea2bfce2e1dd8e825ad468aba35d2486')
                mail = ModuleType('private_owner_mail'); exec(compile(code, str(source), 'exec'), mail.__dict__)
                password, pin, authority = private(fd, 'owner-mail.handoff').split(b'\n', 2)
                mail_intent = save(helper, root, fd, 'owner-mail.intent.json', {'firstUseIntentSha256': intent_sha,
                    'ownerSubject': site['subject'], 'leafSha256': pin.decode('ascii'), 'caSha256': sha(authority),
                    'action': 'receive-and-redeem-once'})
                box = mail.inbox(authority, pin, password)
            with box as client:
                stage[0] = 'native browser login'
                kwargs = {'delivery': lambda: mail.await_link(client, site['subject'])} if verify_delivery else {}
                result = browser_journey(module, browser, helper, *creds, preserve, stage, account_ui, **kwargs)
            stage[0] = 'credentialed and anonymous native readback'
            readback(trust, site, result['bearer'], stage)
            if account_ui:
                require_account_ui(result, stage)
            if verify_delivery:
                save(helper, root, fd, 'owner-mail.result.json', {'intentSha256': mail_intent,
                    'sameSubjectNativeAccountReturn': True, 'ownerInboxVerificationRedeemed': True})
    stage[0] = 'result'
    save(helper, root, fd, phase + '.result.json', result_for(intent, intent_sha))


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Do not echo unrecognized arguments if a caller mistakenly supplies secrets.
        self.exit(2, 'Invalid guest Keycloak browser arguments; see --help.\n')


def main():
    parser = ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--phase', choices=PHASES, required=True)
    parser.add_argument('--chromium', type=Path, required=True, help='canonical actual Chromium ELF path')
    parser.add_argument('--chromium-sha256', required=True, help='independently selected ELF byte SHA256')
    parser.add_argument('--playwright-module', type=Path, required=True,
                        help='canonical directory of existing trusted Node Playwright (>=1.48)')
    parser.add_argument('--account-ui-readback', action='store_true',
                        help='require stock owner profile controls and fresh-context DOM denial in every phase')
    parser.add_argument('--verify-owner-delivery', action='store_true', help='first-use only: redeem the genuine private message in the original account flow')
    args = parser.parse_args()
    os.umask(0o077)
    stage = ['local admission']
    diagnostic = os.dup(2)
    try:
        # Child stderr, Playwright errors, console messages and traces must not
        # export login form data, QR material, tokens, or session URLs.
        with open(os.devnull, 'wb') as quiet:
            os.dup2(quiet.fileno(), 1)
            os.dup2(quiet.fileno(), 2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with fixture(args.fixture) as fd:
            absent(fd, args.phase + '.intent.json', args.phase + '.result.json', args.phase + '.failure-stage')
            try:
                execute(args.fixture, fd, args.phase, args.chromium, args.chromium_sha256,
                        args.playwright_module, stage, args.account_ui_readback, args.verify_owner_delivery)
            except (Exception, KeyboardInterrupt):
                # The offline transport discards runner stderr. Retain only the fixed local stage,
                # never a browser error, request URL, form field, cookie, userinfo or TOTP value.
                out = os.open(args.phase + '.failure-stage', os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
                              0o600, dir_fd=fd)
                with os.fdopen(out, 'wb') as stream:
                    stream.write((stage[0] + '\n').encode('ascii')); stream.flush(); os.fsync(stream.fileno())
                os.fsync(fd)
                raise
        return 0
    except (Exception, KeyboardInterrupt):
        os.write(diagnostic, f'Guest Keycloak browser failed at {stage[0]}; retain any intent; do not replay.\n'.encode())
        return 1
    finally:
        os.close(diagnostic)


if __name__ == '__main__':
    sys.exit(main())

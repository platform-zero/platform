#!/usr/bin/env python3
"""Real Keykeeper + Keycloak browser OIDC/PKCE/MFA UI; restored original entry is read only."""
if not __debug__:
    raise SystemExit('Optimized Python is prohibited before imports/effects')
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from urllib.parse import urlsplit


def need(value, message='Keykeeper browser observation refused'):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private(path):
    file = Path(path)
    need(file.is_absolute() and file.resolve() == file)
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and (info.st_mode & 0o777) == 0o600 and
             info.st_uid == os.getuid() and info.st_nlink == 1 and 0 < info.st_size <= 1024 * 1024)
        raw = os.read(fd, 1024 * 1024 + 1)
        need(len(raw) == info.st_size)
        return raw
    finally:
        os.close(fd)


def save_custody(directory, filename, data):
    directory = Path(directory)
    need(directory.is_absolute() and directory.resolve() == directory and directory.stat().st_uid == os.getuid() and
         (directory.stat().st_mode & 0o777) == 0o700 and filename in
         {'keykeeper-browser-totp.json', 'identity-browser-totp.json', 'identity-operator-callback.json'})
    return save(directory / filename, data)


def save(path, data):
    raw = json.dumps(data, sort_keys=True, separators=(',', ':')).encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        need(os.write(fd, raw) == len(raw))
        os.fsync(fd)
    finally:
        os.close(fd)
    return sha(raw)


def totp(seed, algorithm):
    need(algorithm in ('sha1', 'sha256') and re.fullmatch(r'[A-Z2-7]{16,128}', seed))
    secret = base64.b32decode(seed + '=' * (-len(seed) % 8))
    count = int(time.time()) // 30
    mac = hmac.new(secret, count.to_bytes(8, 'big'), getattr(hashlib, algorithm)).digest()
    offset = mac[-1] & 0xf
    return f'{(int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff) % 1000000:06d}'


def execute(request, browser_factory=None, restore_check=None):
    invocation = request['invocation']
    phase = invocation['binding']['phase']
    need(invocation['serviceId'] == 'keykeeper' and invocation['surface'] == 'WEB' and
         invocation['variant'] == 'BROWSER' and invocation['journey'] == 'workflow' and phase in ('INSTALL', 'RESTORE'))
    required = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == required and request['url'] == 'https://keykeeper.datamancy.net/')
    config = request['context']
    need(config['identityOrigin'] == 'https://auth.datamancy.net/' and config['origin'] == request['url'])
    browser = Path(config['browserExecutable'])
    need(browser.is_absolute() and browser.resolve() == browser and browser.is_file() and
         sha(browser.read_bytes()) == config['browserSha256'])
    username = config['username']
    need(re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', username))
    password = private(config['passwordFile']).decode().strip()
    need(12 <= len(password) <= 256 and '\n' not in password)
    root = Path(request['artifactDirectory'])
    need(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
         (root.stat().st_mode & 0o777) == 0o700)
    oracle = request.get('sourceOracle')
    if phase == 'INSTALL':
        need(oracle is None)
        source = private(config['sourceBundleFile'])
        need(sha(source) == config['sourceBundleSha256'] and
             json.loads(source)['request']['id'] == invocation['binding']['generationId'])
    else:
        need(isinstance(oracle, dict) and oracle.get('schemaVersion') == 1 and
             oracle.get('generationId') != invocation['binding']['generationId'] and
             oracle.get('sourceBundleSha256') == config['originalSourceBundleSha256'] and
             re.fullmatch(r'[a-f0-9-]{36}', oracle.get('id', '')) and
             re.fullmatch(r'[a-f0-9]{64}', oracle.get('valueSha256', '')))
        need(restore_check is not None and restore_check(config, invocation, oracle) ==
             {'restore-isolation': True, 'bootstrap-not-replayed': True})
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=str(browser), headless=True)
    else:
        playwright = None
    instance = None
    try:
        instance = browser_factory()
        ctx = instance.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False)
        page = ctx.new_page()
        allowed = {'keykeeper.datamancy.net', 'auth.datamancy.net'}
        page.route('**/*', lambda route: route.continue_() if urlsplit(route.request.url).hostname in allowed else route.abort())
        page.goto(config['origin'], wait_until='domcontentloaded')
        page.locator('#login').click()
        page.wait_for_url(re.compile(r'^https://auth\.datamancy\.net/'))
        page.locator('input[name=username]').fill(username)
        page.locator('input[name=password]').fill(password)
        page.locator('#kc-login').click()
        page.wait_for_function("location.hostname === 'keykeeper.datamancy.net' || "
                               "!!document.querySelector('input[name=password-new],input[name=totpSecret],input[name=otp]')",
                               timeout=20000)
        # Enrollment is genuine Keycloak UI: no direct-access password grant or API substitute.
        if phase == 'INSTALL' and page.locator('input[name=password-new]').count():
            replacement = private(config['newPasswordFile']).decode().strip()
            need(replacement != password and len(replacement) >= 16)
            page.locator('input[name=password-new]').fill(replacement)
            page.locator('input[name=password-confirm]').fill(replacement)
            page.locator('input[type=submit]').first.click()
            page.wait_for_function("location.hostname === 'keykeeper.datamancy.net' || "
                                   "!!document.querySelector('input[name=totpSecret],input[name=otp]')", timeout=20000)
        if phase == 'INSTALL' and page.locator('input[name=totpSecret]').count():
            seed = page.locator('input[name=totpSecret]').input_value().upper()
            need(page.locator('#kc-totp-secret-qr-code').is_visible())
            save_custody(config['custodyDirectory'], 'keykeeper-browser-totp.json',
                         {'seed': seed, 'algorithm': config['otpAlgorithm']})
            page.locator('input[name=totp]').fill(totp(seed, config['otpAlgorithm']))
            page.locator('input[type=submit]').first.click()
        elif page.locator('input[name=otp]').count():
            enrolled = json.loads(private(config['totpFile']))
            page.locator('input[name=otp]').fill(totp(enrolled['seed'], enrolled['algorithm']))
            page.locator('input[type=submit]').first.click()
        page.wait_for_url(config['origin'], timeout=30000)
        page.wait_for_function("document.querySelector('#status').textContent === 'Done'", timeout=10000)
        if phase == 'INSTALL':
            before = set(page.locator('#items option').evaluate_all('(options) => options.map(o => o.value)'))
            value = 'original-browser-entry-' + sha(os.urandom(48))
            page.locator('#newValue').fill(value)
            page.locator('#create').click()
            page.wait_for_function('(prior) => document.querySelectorAll("#items option").length === prior + 1', arg=len(before), timeout=10000)
            ids = set(page.locator('#items option').evaluate_all('(options) => options.map(o => o.value)')) - before
            need(len(ids) == 1 and re.fullmatch(r'[a-f0-9-]{36}', next(iter(ids))), 'Cannot identify exact new entry')
            oracle = {'schemaVersion': 1, 'generationId': invocation['binding']['generationId'],
                      'sourceBundleSha256': config['sourceBundleSha256'], 'id': next(iter(ids)), 'valueSha256': sha(value.encode())}
        page.locator('#items').select_option(oracle['id'])
        page.locator('#read').click()
        page.wait_for_function("document.querySelector('#value').textContent.length > 0", timeout=10000)
        need(sha(page.locator('#value').inner_text().encode()) == oracle['valueSha256'], 'Original entry changed')
        # No screenshot is taken while the secret is visible. Clear it before taking UI evidence.
        page.locator('#value').evaluate('(node) => { node.textContent = ""; }')
        image = page.screenshot(full_page=False)
        need(len(image) <= 4 * 1024 * 1024)
        screenshot = root / 'keeper-browser.png'
        fd = os.open(screenshot, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            need(os.write(fd, image) == len(image)); os.fsync(fd)
        finally:
            os.close(fd)
        anonymous = instance.new_context(ignore_https_errors=False, service_workers='block')
        denied = anonymous.new_page()
        denied.goto(config['origin'])
        denied.locator('#read').click()
        need(denied.locator('#status').inner_text() == 'Sign in or connect first' and
             oracle['id'] not in denied.locator('#items').inner_text() and
             not denied.locator('#value').inner_text(), 'Anonymous Keykeeper UI exposed original entry')
        reply = anonymous.request.get(config['origin'] + 'api/items/' + oracle['id'])
        need(reply.status == 403, 'Unauthenticated native API bypass')
        return {key: True for key in required}, oracle, screenshot
    finally:
        if instance is not None:
            instance.close()
        if playwright is not None:
            playwright.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = json.loads(private(args.request))
        root = Path(request['artifactDirectory'])
        need(Path(args.result).parent == root and not Path(args.result).exists())
        save(root / 'keeper-browser-intent.json', {'invocationId': request['invocation']['invocationId'],
                                                  'requestSha256': sha(private(args.request))})
        restore_check = None
        if request['invocation']['binding']['phase'] == 'RESTORE':
            from d05_identity_common import restore_admission
            restore_check = restore_admission
        assertions, oracle, screenshot = execute(request, restore_check=restore_check)
        artifacts = {'keeper-browser-intent.json': sha(private(root / 'keeper-browser-intent.json')),
                     screenshot.name: sha(screenshot.read_bytes())}
        save(args.result, {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
                           'assertions': assertions, 'oracle': oracle, 'artifacts': artifacts})
    except (Exception, KeyboardInterrupt):
        print('Keykeeper browser journey failed; retain intent and never replay uncertain UI writes', file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()

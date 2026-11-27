#!/usr/bin/python3
"""Actual Planka browser workflow: INSTALL writes once via UI, RESTORE reads original IDs.

The API is used only for independent readback of IDs/authorization after the real Planka UI
has visibly created/moved/commented the card. It never creates a replacement source object.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import stat
from urllib.parse import urlsplit


def require(condition, message):
    if not condition:
        raise ValueError(message)


def private(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, 'Noncanonical browser input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size in range(1, 4 * 1024 * 1024 + 1),
                'Unsafe browser input')
        return os.read(fd, 4 * 1024 * 1024 + 1)
    finally:
        os.close(fd)


def save(path, payload):
    data = (json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return hashlib.sha256(data).hexdigest()


def lookup(client, name):
    def exactly(items, predicate):
        matching = [item for item in items if predicate(item)]
        require(len(matching) == 1, 'Original browser entity not uniquely present')
        return matching[0]
    project = exactly(client.api('/projects')['items'], lambda item: item.get('name') == name)
    board = exactly(client.api('/projects/' + project['id'] + '/boards')['items'],
                    lambda item: item.get('name') == name)
    lists = client.api('/boards/' + board['id'] + '/lists')['items']
    done = exactly(lists, lambda item: item.get('name') == 'Done')
    card = exactly(client.api('/lists/' + done['id'] + '/cards')['items'],
                   lambda item: item.get('name') == name)
    comment = exactly(client.api('/cards/' + card['id'] + '/comments')['items'],
                      lambda item: item.get('text') == 'Retained comment ' + name)
    return {'projectId': project['id'], 'boardId': board['id'], 'cardId': card['id'],
            'doneListId': done['id'], 'commentId': comment['id'], 'name': name,
            'description': 'Synthetic invocation-bound browser restore fixture',
            'comment': 'Retained comment ' + name}


def login(page, account, origin):
    page.goto(origin, wait_until='domcontentloaded', timeout=30000)
    require(urlsplit(page.url).hostname == 'planka.datamancy.net', 'Planka browser left approved origin')
    page.get_by_role('textbox', name=re.compile(r'email|username', re.I)).fill(account['username'])
    page.get_by_label(re.compile(r'password', re.I)).fill(account['password'])
    page.get_by_role('button', name=re.compile(r'^(log in|sign in)$', re.I)).click()
    page.get_by_role('button', name=re.compile(r'project|create', re.I)).first.wait_for(timeout=30000)


def create_in_ui(page, name, description):
    """No direct API write fallback: missing product controls fail closed without retry."""
    page.get_by_role('button', name=re.compile(r'create project|add project', re.I)).click()
    page.get_by_role('textbox', name=re.compile(r'project name|name', re.I)).last.fill(name)
    page.get_by_role('button', name=re.compile(r'^(create|add)$', re.I)).last.click()
    page.get_by_text(name, exact=True).first.click()
    page.get_by_role('button', name=re.compile(r'create board|add board', re.I)).click()
    page.get_by_role('textbox', name=re.compile(r'board name|name', re.I)).last.fill(name)
    page.get_by_role('button', name=re.compile(r'^(create|add)$', re.I)).last.click()
    page.get_by_text(name, exact=True).first.click()
    for label in ('Todo', 'Done'):
        page.get_by_role('button', name=re.compile(r'add list|create list', re.I)).click()
        page.get_by_role('textbox', name=re.compile(r'list name|name', re.I)).last.fill(label)
        page.get_by_role('button', name=re.compile(r'^(create|add)$', re.I)).last.click()
    todo = page.get_by_text('Todo', exact=True).last
    todo.wait_for(timeout=20000)
    page.get_by_role('button', name=re.compile(r'add card|create card', re.I)).first.click()
    page.get_by_role('textbox', name=re.compile(r'card name|name', re.I)).last.fill(name)
    page.get_by_role('button', name=re.compile(r'^(create|add)$', re.I)).last.click()
    page.get_by_text(name, exact=True).last.click()
    page.get_by_role('textbox', name=re.compile(r'description', re.I)).fill(description)
    page.get_by_role('button', name=re.compile(r'^save$', re.I)).click()
    page.get_by_role('textbox', name=re.compile(r'comment', re.I)).fill('Retained comment ' + name)
    page.get_by_role('button', name=re.compile(r'comment|send', re.I)).last.click()
    page.get_by_text('Retained comment ' + name, exact=True).wait_for(timeout=20000)
    page.get_by_role('button', name=re.compile(r'move', re.I)).click()
    page.get_by_role('menuitem', name=re.compile(r'^Done$', re.I)).click()
    page.get_by_text(name, exact=True).last.wait_for(timeout=20000)


def browser_context(playwright, executable, phase, context, origin):
    options = {'executable_path': str(executable), 'headless': True, 'args': ['--no-proxy-server']}
    if phase == 'RESTORE':
        bridge = context['bridge']
        require(bridge['originalHost'] == 'planka.datamancy.net' and bridge['port'] == 443 and
                bridge['caFile'] == context['caFile'] and
                all(re.fullmatch('[a-f0-9]{64}', bridge[key]) for key in
                    ('sourceStoppedProofSha256', 'targetIsolationProofSha256')),
                'Source-stopped original-hostname bridge missing')
        address = ipaddress.ip_address(bridge['address'])
        require(address.version == 4 and address.is_private and not address.is_loopback,
                'Unscoped restored browser address')
        # A13 owns exactly this fresh private NSS profile and original CA adoption, never a
        # system-wide trust install, --ignore-certificate-errors, or an unrelated browser home.
        profile = Path(context['isolatedBrowserProfile'])
        require(profile.is_absolute() and profile.resolve() == profile and profile.is_dir() and
                stat.S_IMODE(profile.stat().st_mode) == 0o700 and profile.stat().st_uid == os.getuid() and
                re.fullmatch('[a-f0-9]{64}', context['browserCaAdoptionProofSha256']),
                'No scoped original-CA browser trust revision')
        options['args'].append('--host-resolver-rules=MAP planka.datamancy.net ' + str(address) + ', EXCLUDE localhost')
        return playwright.chromium.launch_persistent_context(user_data_dir=str(profile),
            ignore_https_errors=False, service_workers='block', **options)
    require('bridge' not in context and 'isolatedBrowserProfile' not in context and
            origin == 'https://planka.datamancy.net/', 'INSTALL may not redirect browser hostname')
    browser = playwright.chromium.launch(**options)
    return browser.new_context(ignore_https_errors=False, service_workers='block'), browser


def execute(request, playwright_factory=None, native_factory=None):
    invocation = request['invocation']
    phase = invocation['binding']['phase']
    require(request['schemaVersion'] == 1 and invocation['serviceId'] == 'planka' and
            invocation['surface'] == 'WEB' and invocation['variant'] == 'BROWSER' and
            phase in ('INSTALL', 'RESTORE'), 'Foreign Planka browser invocation')
    required = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    require(set(invocation['requiredAssertions']) == required, 'Planka browser assertions changed')
    context = request['context']
    origin = request['url']
    require(origin == context['origin'] == 'https://planka.datamancy.net/', 'Foreign browser origin')
    executable = Path(context['browserExecutable'])
    require(executable.is_absolute() and executable.resolve() == executable and executable.is_file(),
            'Unpinned browser executable')
    digest = hashlib.sha256()
    with executable.open('rb') as binary:
        for part in iter(lambda: binary.read(65536), b''):
            digest.update(part)
    require(digest.hexdigest() == context['browserSha256'], 'Browser binary changed')
    credentials = json.loads(private(context['credentials']))
    require(set(credentials) == {'owner', 'outsider'} and all(set(account) == {'username', 'password'}
            for account in credentials.values()), 'Two preprovisioned browser principals required')
    if native_factory is None:
        native = runpy.run_path(str(Path(__file__).with_name('planka-native.py')))
        native_factory = native['Client']
        runtime_check = native['restored_runtime']
        readback = native['readback']
    else:
        runtime_check = native_factory['restored_runtime']
        readback = native_factory['readback']
        native_factory = native_factory['Client']
    client = native_factory(origin, context['caFile'], context.get('acceptanceCookie'),
                            context['bridge']) if phase == 'RESTORE' else native_factory(
                                origin, context['caFile'], context.get('acceptanceCookie'))
    client.login(credentials)
    if phase == 'INSTALL':
        require(request['sourceOracle'] is None, 'INSTALL must create its own browser fixture')
        name = 'p0v3-browser-' + hashlib.sha256(invocation['invocationId'].encode()).hexdigest()[:16]
        oracle = None
    else:
        oracle = request['sourceOracle']
        require(isinstance(oracle, dict) and set(oracle) ==
                {'projectId', 'boardId', 'cardId', 'doneListId', 'commentId', 'name', 'description', 'comment'} and
                re.fullmatch('p0v3-browser-[a-f0-9]{16}', oracle['name']), 'Original browser oracle required')
    root = Path(request['artifactDirectory'])
    require(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
            stat.S_IMODE(root.stat().st_mode) == 0o700, 'Unsafe browser evidence directory')
    browser = None
    context_browser = None
    driver = None
    try:
        if playwright_factory is None:
            from playwright.sync_api import sync_playwright
            driver = sync_playwright().start()
        else:
            driver = playwright_factory()
        launched = browser_context(driver, executable, phase, context, origin)
        context_browser, browser = launched if isinstance(launched, tuple) else (launched, None)
        page = context_browser.new_page()
        page.route('**/*', lambda route: route.continue_() if
                   urlsplit(route.request.url).scheme == 'https' and
                   urlsplit(route.request.url).hostname == 'planka.datamancy.net' and
                   urlsplit(route.request.url).port is None else route.abort())
        login(page, credentials['owner'], origin)
        if phase == 'INSTALL':
            # A lost UI POST ACK must leave an original case fence before any mutation.
            save(root / 'planka-browser-create.intent.json', {'invocationId': invocation['invocationId'],
                'generationId': invocation['binding']['generationId'], 'host': 'planka.datamancy.net',
                'owner': credentials['owner']['username'], 'name': name})
            create_in_ui(page, name, 'Synthetic invocation-bound browser restore fixture')
            oracle = lookup(client, name) # Read only: original native DB IDs from UI writes.
            save(root / 'planka-browser-create.result.json', {'invocationId': invocation['invocationId'],
                'oracle': oracle})
        else:
            page.goto(origin + 'projects/' + oracle['projectId'] + '/boards/' + oracle['boardId'],
                      wait_until='domcontentloaded', timeout=30000)
            page.get_by_text(oracle['name'], exact=True).last.click(timeout=30000)
            page.get_by_text(oracle['comment'], exact=True).wait_for(timeout=30000)
            page.get_by_text('Done', exact=True).wait_for(timeout=30000)
        observed = readback(client, oracle)
        require(all(observed.values()), 'Original browser project/card/comment or outsider denial changed')
        image = page.screenshot(full_page=False)
        # This is a disposable, scoped browser profile; clear its session before making an
        # anonymous read. Native readback separately checks the actual outsider principal.
        context_browser.clear_cookies()
        page.evaluate('localStorage.clear(); sessionStorage.clear()')
        anonymous = context_browser.new_page()
        anonymous.goto(origin, wait_until='domcontentloaded', timeout=30000)
        require(oracle['name'] not in anonymous.locator('body').inner_text(), 'Private browser board leaked')
        require(0 < len(image) <= 4 * 1024 * 1024, 'Oversized browser screenshot')
        screenshot = root / 'planka-browser.png'
        fd = os.open(screenshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(image)
            output.flush()
            os.fsync(output.fileno())
        assertions = {'browser-workflow': True, 'browser-authorization-denial': observed['authorization-denial']}
        if phase == 'RESTORE':
            assertions['source-oracle-readback'] = all(observed.values())
            assertions.update(runtime_check(context, invocation['binding']['generationId']))
        require(set(assertions) == required and all(assertions.values()), 'Browser assertion incomplete')
        artifacts = {'planka-browser.png': hashlib.sha256(image).hexdigest(),
            'planka-browser-proof.json': save(root / 'planka-browser-proof.json',
                {'oracle': oracle, 'phase': phase, 'browserSha256': context['browserSha256']})}
        if phase == 'INSTALL':
            for name in ('planka-browser-create.intent.json', 'planka-browser-create.result.json'):
                artifacts[name] = hashlib.sha256(private(root / name)).hexdigest()
        return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'assertions': assertions,
                'oracle': oracle, 'artifacts': artifacts}
    finally:
        if context_browser is not None:
            context_browser.close()
        if browser is not None:
            browser.close()
        if driver is not None:
            driver.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    arguments = parser.parse_args()
    try:
        result = execute(json.loads(private(arguments.request)))
        save(arguments.result, result)
    except Exception:
        raise SystemExit('Planka browser workflow failed or uncertain; never replay its UI writes') from None


if __name__ == '__main__':
    main()

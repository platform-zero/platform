#!/usr/bin/python3
"""Actual Planka browser workflow: INSTALL writes once via UI, RESTORE reads original IDs.

The historical C1 contract is not an appliance entry point. The native client signs in
and checks original actors, object IDs and authorization; it never writes a board fixture.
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


def original_actors(client, credentials, context):
    raw = private(context['originalPlankaEnrollmentFile'])
    require(hashlib.sha256(raw).hexdigest() == context['originalPlankaEnrollmentSha256'],
            'Changed original enrollment')
    original = json.loads(raw)
    actors = {}
    for key, role in [('owner', 'admin'), ('outsider', 'boardUser')]:
        item = client.api('/users/me', role=key)['item']
        require(item['role'] == role and item['username'] == credentials[key]['username'] and
                item['id'] == original[key + 'Id'] and re.fullmatch('[0-9]+', item['id']) and
                item['name'], 'Wrong original Planka principal')
        actors[key] = item
    require(actors['owner']['id'] != actors['outsider']['id'] and
            actors['owner']['name'] != actors['outsider']['name'], 'Indistinguishable browser principals')
    return actors


def lookup(client, name, card_id, actors):
    # Start at the card opened in the UI; never pick a substitute by searching all projects.
    require(re.fullmatch('[0-9]+', card_id), 'Invalid original card route')
    card = client.api('/cards/' + card_id)['item']
    board = client.api('/boards/' + card['boardId'])
    project = client.api('/projects/' + board['item']['projectId'])['item']
    require(project['type'] == 'private' and project['name'] == board['item']['name'] == card['name'] == name
            and card['id'] == card_id and board['item']['id'] == card['boardId'] and
            project['id'] == board['item']['projectId'], 'Wrong original private project/board/card')
    lists = [row for row in board['included']['lists'] if row['id'] == card['listId'] and
             row['boardId'] == card['boardId'] and row['name'] == 'Done']
    members = board['included']['boardMemberships']
    require(isinstance(members, list) and all(m['boardId'] == card['boardId'] and
            m['userId'] != actors['outsider']['id'] for m in members), 'Not a private board nonmember')
    comments = [row for row in client.api('/cards/' + card_id + '/comments')['items'] if
                row['cardId'] == card_id and row['text'] == 'Retained comment ' + name and
                row['userId'] == actors['owner']['id']]
    require(len(lists) == len(comments) == 1, 'Original browser entity not uniquely present')
    require(card['description'] == 'Synthetic invocation-bound browser restore fixture', 'Wrong card description')
    return {'projectId': project['id'], 'boardId': card['boardId'], 'cardId': card_id,
            'doneListId': card['listId'], 'commentId': comments[0]['id'], 'name': name,
            'description': card['description'], 'comment': comments[0]['text']}


def login(page, account, origin, display_name):
    page.goto(origin + 'login', wait_until='domcontentloaded', timeout=30000)
    require(page.url == origin + 'login', 'Expected a fresh Planka login')
    page.locator("input[type='email'], input[type='text']").first.fill(account['username'])
    password = page.locator("input[type='password']")
    password.fill(account['password'])
    password.press('Enter')
    # A boardUser need not have any create-project button. Terms are not accepted here.
    page.get_by_text(display_name, exact=True).wait_for(timeout=30000)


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
    page.wait_for_url(re.compile(r'^https://planka\.datamancy\.net/cards/[0-9]+$'), timeout=20000)
    card_id = urlsplit(page.url).path.split('/')[-1]
    page.get_by_role('textbox', name=re.compile(r'description', re.I)).fill(description)
    page.get_by_role('button', name=re.compile(r'^save$', re.I)).click()
    page.get_by_role('textbox', name=re.compile(r'comment', re.I)).fill('Retained comment ' + name)
    page.get_by_role('button', name=re.compile(r'comment|send', re.I)).last.click()
    page.get_by_text('Retained comment ' + name, exact=True).wait_for(timeout=20000)
    return card_id


def move_to_done(page, client, card_id, name):
    # The board has two add-card controls. Do not count a card created in Done and
    # "moved" to Done. Check the same open card immediately before the UI move.
    card = client.api('/cards/' + card_id)['item']
    board = client.api('/boards/' + card['boardId'])
    require(card['id'] == card_id and card['name'] == name and board['item']['id'] == card['boardId'] and
            any(row['id'] == card['listId'] and row['boardId'] == card['boardId'] and row['name'] == 'Todo'
                for row in board['included']['lists']), 'Original card not in Todo before move')
    page.get_by_role('button', name=re.compile(r'move', re.I)).click()
    page.get_by_role('menuitem', name=re.compile(r'^Done$', re.I)).click()
    page.get_by_text(name, exact=True).last.wait_for(timeout=20000)


def targets(origin, oracle):
    require(all(re.fullmatch('[0-9]+', oracle[k]) for k in ('boardId', 'cardId')), 'Invalid original routes')
    return [origin + 'boards/' + oracle['boardId'], origin + 'cards/' + oracle['cardId']]


def read_in_ui(page, origin, oracle):
    board_url, card_url = targets(origin, oracle)
    page.goto(board_url, wait_until='domcontentloaded', timeout=30000)
    page.get_by_text('Todo', exact=True).wait_for(timeout=30000)
    card = page.locator('a[href="/cards/' + oracle['cardId'] + '"]')
    card.wait_for(timeout=30000)
    require(oracle['name'] in card.inner_text().splitlines(), 'Original card label not rendered')
    # A page-wide "Done" header also exists when the card renders in Todo. Walk only
    # as far as the first ancestor containing either list label; reject a board-wide match.
    group = card.locator('xpath=ancestor::*[.//*[normalize-space(.)="Todo" or normalize-space(.)="Done"]][1]')
    group.get_by_text('Done', exact=True).wait_for(timeout=30000)
    require(not group.get_by_text('Todo', exact=True).count() and page.url == board_url,
            'Original card not rendered in Done on its board')
    page.goto(card_url, wait_until='domcontentloaded', timeout=30000)
    for key in ('name', 'description', 'comment'):
        page.get_by_text(oracle[key], exact=True).first.wait_for(timeout=30000)
    require(page.url == card_url, 'Original card not rendered at its native route')


def deny_in_ui(page, origin, oracle, outsider_name=None):
    for kind, url in zip(('board', 'card'), targets(origin, oracle)):
        page.goto(url, wait_until='domcontentloaded', timeout=30000)
        if outsider_name is None:
            password = page.locator("input[type='password']")
            password.wait_for(timeout=30000)
            require(page.url.split('?', 1)[0] == origin + 'login', 'Expected anonymous login gate')
        else:
            # Require an affirmative app refusal *and* the signed-in actor, not a blank
            # shell, login redirect, native status, or absence from the project index.
            page.get_by_text(re.compile(rf'^{kind} (?:was )?not found\.?$|^access denied\.?$',
                                        re.I)).wait_for(timeout=30000)
            page.get_by_text(outsider_name, exact=True).wait_for(timeout=30000)
            require(page.url in (url, origin) and not page.locator("input[type='password']").is_visible(),
                    'Anonymous or foreign refusal is not nonmembership')
        body = page.locator('body').inner_text()
        require(all(oracle[key] not in body for key in ('name', 'description', 'comment')),
                'Protected browser content visible')


def scope(context):
    context.route('**/*', lambda route: route.continue_() if
                  urlsplit(route.request.url)[:2] == ('https', 'planka.datamancy.net') else route.abort())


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
            invocation['surface'] == 'WEB' and invocation['variant'] == 'BROWSER' and invocation['journey'] == 'workflow' and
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
    if phase == 'INSTALL':
        require(request['sourceOracle'] is None and 'bridge' not in context and 'isolatedBrowserProfile' not in context,
                'INSTALL must create its own browser fixture without restore routing')
        name = 'p0v3-browser-' + hashlib.sha256(invocation['invocationId'].encode()).hexdigest()[:16]
        oracle = None
    else:
        oracle = request['sourceOracle']
        require(isinstance(oracle, dict) and set(oracle) ==
                {'projectId', 'boardId', 'cardId', 'doneListId', 'commentId', 'name', 'description', 'comment'} and
                re.fullmatch('p0v3-browser-[a-f0-9]{16}', oracle['name']) and
                all(re.fullmatch('[0-9]+', oracle[k]) for k in
                    ('projectId', 'boardId', 'cardId', 'doneListId', 'commentId')), 'Original browser oracle required')
    root = Path(request['artifactDirectory'])
    require(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
            stat.S_IMODE(root.stat().st_mode) == 0o700, 'Unsafe browser evidence directory')
    client = native_factory(origin, context['caFile'], context.get('acceptanceCookie'),
                            context['bridge']) if phase == 'RESTORE' else native_factory(
                                origin, context['caFile'], context.get('acceptanceCookie'))
    client.login(credentials)
    actors = original_actors(client, credentials, context)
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
        engine = browser or context_browser.browser
        require(engine is not None, 'Cannot isolate outsider and anonymous browser sessions')
        scope(context_browser)
        page = context_browser.new_page()
        login(page, credentials['owner'], origin, actors['owner']['name'])
        if phase == 'INSTALL':
            # A lost UI POST ACK must leave an original case fence before any mutation.
            save(root / 'planka-browser-create.intent.json', {'invocationId': invocation['invocationId'],
                'generationId': invocation['binding']['generationId'], 'host': 'planka.datamancy.net',
                'owner': credentials['owner']['username'], 'name': name})
            card_id = create_in_ui(page, name, 'Synthetic invocation-bound browser restore fixture')
            move_to_done(page, client, card_id, name)
            oracle = lookup(client, name, card_id, actors)
            save(root / 'planka-browser-create.result.json', {'invocationId': invocation['invocationId'],
                'oracle': oracle})
        else:
            require(lookup(client, oracle['name'], oracle['cardId'], actors) == oracle,
                    'Restored original entity or actor decision changed')
        read_in_ui(page, origin, oracle)
        observed = readback(client, oracle)
        require(all(observed.values()), 'Original browser project/card/comment or outsider denial changed')
        image = page.screenshot(full_page=False)
        for actor in ('outsider', None):
            isolated = engine.new_context(ignore_https_errors=False, service_workers='block')
            try:
                scope(isolated)
                other = isolated.new_page()
                display = actors[actor]['name'] if actor else None
                if actor:
                    login(other, credentials[actor], origin, display)
                deny_in_ui(other, origin, oracle, display)
            finally:
                isolated.close()
        require(0 < len(image) <= 4 * 1024 * 1024, 'Oversized browser screenshot')
        screenshot = root / 'planka-browser.png'
        fd = os.open(screenshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(image)
            output.flush()
            os.fsync(output.fileno())
        # Both protected deep links have now been exercised by all three browser sessions.
        assertions = {'browser-workflow': True, 'browser-authorization-denial': True}
        if phase == 'RESTORE':
            assertions['source-oracle-readback'] = all(observed.values())
            assertions.update(runtime_check(context, invocation['binding']['generationId']))
        require(set(assertions) == required and all(assertions.values()), 'Browser assertion incomplete')
        artifacts = {'planka-browser.png': hashlib.sha256(image).hexdigest(),
            'planka-browser-proof.json': save(root / 'planka-browser-proof.json',
                {'oracle': oracle, 'phase': phase, 'browserSha256': context['browserSha256'],
                 'ownerId': actors['owner']['id'], 'nonmemberId': actors['outsider']['id'],
                 'checkedUrls': targets(origin, oracle), 'nonmember': 'signed-in-refusal',
                 'anonymous': 'login-required'})}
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


def execute_appliance_browser(binding, row, paths, verify, save_case, check_only):
    require(binding['case'] == 'planka--workflow--web--browser', 'Foreign appliance case')
    host = runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))
    return host['execute'](binding, row, paths, verify, save_case, check_only)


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

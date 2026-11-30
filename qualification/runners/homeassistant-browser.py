#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
from pathlib import Path
import re
from datetime import datetime, timedelta
from urllib.parse import quote, urlsplit
source_spec = importlib.util.spec_from_file_location('home_phase_source', Path(__file__).with_name('home_phase_source.py'))
source = importlib.util.module_from_spec(source_spec); source_spec.loader.exec_module(source)
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

def actor(page, identity, *, owner):
    page.wait_for_function("() => !!document.querySelector('home-assistant')?.hass?.user", timeout=25000)
    user = page.evaluate('''() => {
        const {id, is_owner, is_admin} = document.querySelector('home-assistant').hass.user;
        return {id, is_owner, is_admin};
    }''')
    a.require(user['id'] == identity and user['is_owner'] is owner and user['is_admin'] is owner,
        'Unexpected signed-in HA principal or administrative permission')


def login(page, url, account, identity, *, owner):
    page.goto(url, wait_until='domcontentloaded', timeout=25000)
    # Only a returning native login form, never the first-run owner wizard or
    # the edge issuer. Do not supply HA credentials to a lookalike form.
    form = page.locator('ha-authorize')
    form.locator('input[name="username"]').wait_for(timeout=25000)
    link = urlsplit(page.url)
    a.require(link.scheme == 'https' and link.netloc == urlsplit(url).netloc and
        link.path == '/auth/authorize', 'Not the original HA authorization page')
    form.locator('input[name="username"]').fill(account['username'])
    form.locator('input[name="password"]').fill(account['password'])
    form.get_by_role('button', name=re.compile(r'^(Log in|Sign in|Next)$', re.I)).click()
    actor(page, identity, owner=owner)


def visible_notification(page, native):
    message = native['originalNotificationMessage']
    a.require(message == 'Original recorder event ' + native['originalRecorderEvent'] +
        ' notification ' + native['originalNotificationId'], 'Unbound HA notification text')
    page.get_by_role('button', name=re.compile(r'^Notifications\\b', re.I)).click()
    page.locator('hass-notification-drawer').get_by_text(message, exact=True).wait_for(timeout=15000)
    # Text can be copied to a new notification. Correlate only the visible
    # message; never export the rest of the signed-in user's notifications.
    ids = page.evaluate('''async message => {
        const rows = await document.querySelector('home-assistant').hass.callWS({type:'persistent_notification/get'});
        return rows.filter(row => row.message === message).map(row => row.notification_id);
    }''', message)
    a.require(ids == [native['originalNotificationId']], 'Displayed notification absent, replaced or ambiguous')


def visible_result(page, native):
    original = next(s for s in native['states'] if s['entityId'] == 'input_boolean.private_result')
    shown = page.get_by_text('Private automated result', exact=True)
    shown.wait_for(timeout=15000)
    row = page.evaluate('''id => {
        const state = document.querySelector('home-assistant').hass.states[id];
        return state && [state.entity_id, state.state, state.attributes.friendly_name];
    }''', original['entityId'])
    a.require(row == [original['entityId'], original['state'], 'Private automated result'],
        'Visible HA result differs from original entity or is not readable by this user')
    return shown


def denied_users(page, url, native):
    page.goto(url + 'config/users', wait_until='domcontentloaded', timeout=25000)
    # Do not count hidden text, a login failure, an edge 403, or an unrelated
    # settings heading. Require the actual read-only admin operation to refuse.
    page.locator('home-assistant-main').get_by_text(re.compile(
        r"^(Unauthorized|Not allowed|Permission denied|Access denied|You don't have permission[^.]*)[.!]?$",
        re.I)).wait_for(timeout=15000)
    actor(page, native['outsiderId'], owner=False)
    code = page.evaluate('''async () => {
        try { await document.querySelector('home-assistant').hass.callWS({type: 'config/auth/list'}); }
        catch (e) { return e.code; }
        return 'allowed';
    }''')
    a.require(code == 'unauthorized' and not page.locator('ha-config-users').is_visible(),
        'Original regular HA user did not receive an admin permission denial')


def execute(request):
    host = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'homeassistant' and invocation['surface'] == 'WEB' and
        invocation['variant'] == 'BROWSER' and request['url'] == 'https://' + host + '/',
        'Foreign official HA browser origin')
    if phase == 'RESTORE': receipt = a.startup(request, ['homeassistant-config-init'])
    else:
        a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign HA browser source')
        receipt = None
    native = source.original(request, 'homeassistant', phase, receipt)
    a.require(native['ownerUsername'] == context['homeAssistant']['owner']['username'],
        'Original native owner differs from browser login')
    a.qclient_gate(request, host)
    from playwright.sync_api import sync_playwright
    executable, args = a.chrome(context, host, phase, request=request)
    users = context['homeAssistant']
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, executable_path=executable, args=args)
        try:
            owner = browser.new_page(ignore_https_errors=False)
            a.limit_browser(owner, host, request=request)
            login(owner, request['url'], users['owner'], native['ownerId'], owner=True)
            visible_notification(owner, native)
            owner.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            actor(owner, native['ownerId'], owner=True)
            owner.get_by_text('Private trigger', exact=True).wait_for(timeout=25000)
            # The native adapter already mutated the original state. UI reads it;
            # restored browsers never re-run automation or impersonate native API.
            visible_result(owner, native).click()
            detail = owner.locator('ha-more-info-dialog')
            detail.get_by_text('Private automated result', exact=True).wait_for(timeout=15000)
            detail.get_by_text(re.compile(r'^(History|Activity)$', re.I)).wait_for(timeout=15000)
            # Call through the authenticated frontend instance, never a runner-supplied
            # bearer token. The exact recorder event must still exist in the imported DB.
            instant = datetime.fromisoformat(native['originalRecorderEvent'].replace('Z','+00:00'))
            a.require(instant.tzinfo is not None and instant.utcoffset() is not None,
                'Original browser recorder event has no timezone')
            period = ('history/period/' + quote((instant - timedelta(minutes=1)).isoformat(),safe='') +
                '?filter_entity_id=input_boolean.private_result&end_time=' +
                quote((instant + timedelta(minutes=1)).isoformat(),safe=''))
            events = owner.evaluate('''async path => {
                const frontend = document.querySelector('home-assistant');
                if (!frontend || !frontend.hass || !frontend.hass.callApi) throw Error('No signed-in HA frontend');
                return await frontend.hass.callApi('GET', path);
            }''', period)
            a.require(isinstance(events,list) and any(isinstance(period,list) and
                any(row.get('entity_id') == 'input_boolean.private_result' and
                    row.get('state') == 'on' and
                    row.get('last_updated') == native['originalRecorderEvent'] for row in period)
                for period in events), 'Original browser recorder event not read from authenticated frontend')
            owner.goto(request['url'] + 'config/users', wait_until='domcontentloaded', timeout=25000)
            actor(owner, native['ownerId'], owner=True)
            owner.locator('ha-config-users').get_by_text(users['outsider']['username'], exact=True).wait_for(timeout=15000)
            outsider = browser.new_page(ignore_https_errors=False)
            a.limit_browser(outsider, host, request=request)
            login(outsider, request['url'], users['outsider'], native['outsiderId'], owner=False)
            visible_result(outsider, native)
            denied_users(outsider, request['url'], native)
        finally: browser.close()
    oracle = {'originalEntities':['input_boolean.private_probe','input_boolean.private_result'],
        'owner':users['owner']['username'], 'ownerId':native['ownerId'],
        'outsider':users['outsider']['username'],'outsiderId':native['outsiderId'],
        'originalRecorderEvent':native['originalRecorderEvent'],
        'originalNotificationId':native['originalNotificationId'],
        'originalNotificationMessage':native['originalNotificationMessage']}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original HA browser identity changed')
    return a.complete(request, oracle, {'nativeAutomationVisible':True,
        'originalNotificationVisible':True, 'historicalViewVisible':True,'originalRecorderEvent':native['originalRecorderEvent'],
        'regularUserResultVisible':True, 'otherAccountDenied':True}, 'homeassistant-browser')

def execute_appliance_browser(*args):
    import runpy
    a.require(args[0]['case']=='homeassistant--workflow--web--browser','Foreign appliance case')
    authority=runpy.run_path(str(Path(__file__).with_name('homeassistant_participation.py')))['public_authority']
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](*args, home_authority=authority)

if __name__ == '__main__': a.cli(execute)

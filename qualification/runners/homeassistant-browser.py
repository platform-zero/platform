#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
from pathlib import Path
import re
from datetime import datetime, timedelta
from urllib.parse import quote
source_spec = importlib.util.spec_from_file_location('home_phase_source', Path(__file__).with_name('home_phase_source.py'))
source = importlib.util.module_from_spec(source_spec); source_spec.loader.exec_module(source)
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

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
            owner.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            owner.locator('input[name="username"]').fill(users['owner']['username'])
            owner.locator('input[name="password"]').fill(users['owner']['password'])
            owner.get_by_role('button', name=re.compile('Log in|Sign in',re.I)).click()
            owner.get_by_text('Private trigger', exact=True).wait_for(timeout=25000)
            owner.get_by_text('Private automated result', exact=True).wait_for(timeout=15000)
            # The native adapter already mutated the original state. UI reads it;
            # restored browsers never re-run automation or impersonate native API.
            owner.get_by_text('Private automated result', exact=True).click()
            history = owner.get_by_text(re.compile('History|Activity',re.I)).first
            history.wait_for(timeout=15000)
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
            outsider = browser.new_page(ignore_https_errors=False)
            a.limit_browser(outsider, host, request=request)
            outsider.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            outsider.locator('input[name="username"]').fill(users['outsider']['username'])
            outsider.locator('input[name="password"]').fill(users['outsider']['password'])
            outsider.get_by_role('button', name=re.compile('Log in|Sign in',re.I)).click()
            outsider.goto(request['url'] + 'config', wait_until='domcontentloaded', timeout=25000)
            a.require(outsider.get_by_text(re.compile("Unauthorized|Not allowed|Permission denied|don't have permission|access denied",re.I)).count() > 0,
                'Non-admin HA browser accessed owner configuration')
        finally: browser.close()
    oracle = {'originalEntities':['input_boolean.private_probe','input_boolean.private_result'],
        'owner':users['owner']['username'], 'ownerId':native['ownerId'],
        'outsider':users['outsider']['username'],'outsiderId':native['outsiderId'],
        'originalRecorderEvent':native['originalRecorderEvent']}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original HA browser identity changed')
    return a.complete(request, oracle, {'nativeAutomationVisible':True,
        'historicalViewVisible':True,'originalRecorderEvent':native['originalRecorderEvent'],
        'otherAccountDenied':True}, 'homeassistant-browser')

if __name__ == '__main__': a.cli(execute)

#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
from pathlib import Path
import re
source_spec = importlib.util.spec_from_file_location('home_phase_source', Path(__file__).with_name('home_phase_source.py'))
source = importlib.util.module_from_spec(source_spec); source_spec.loader.exec_module(source)
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

def execute(request):
    host = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'jellyfin' and invocation['surface'] == 'WEB' and
        invocation['variant'] == 'BROWSER' and request['url'] == 'https://' + host + '/',
        'Foreign official media browser origin')
    if phase == 'RESTORE': receipt = a.startup(request, ['jellyfin-media-init'])
    else:
        a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign browser source')
        receipt = None
    native = source.original(request, 'jellyfin', phase, receipt)
    a.qclient_gate(request, host)
    from playwright.sync_api import sync_playwright
    executable, args = a.chrome(context, host, phase, request=request)
    accounts = context['jellyfin']
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, executable_path=executable, args=args)
        try:
            owner = browser.new_page(ignore_https_errors=False)
            a.limit_browser(owner, host, request=request)
            owner.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            owner.locator('#txtUsername').fill(accounts['owner']['username'])
            owner.locator('#txtPassword').fill(accounts['owner']['password'])
            owner.locator('#btnManualLogin').click()
            tone = owner.get_by_text('Platform Zero private tone', exact=True)
            tone.wait_for(timeout=30000)
            # An actual UI detail action and player selection, never REST impersonation.
            tone.click()
            detail_url = owner.url
            a.require(native['itemId'] in detail_url, 'Browser opened a different media item ID')
            favorite = owner.get_by_role('button', name=re.compile('Favorite', re.I))
            favorite.wait_for(timeout=15000)
            a.require(favorite.get_attribute('aria-pressed') == 'true' or
                'selected' in (favorite.get_attribute('class') or '').lower(),
                'Original favorite state not selected in official browser')
            media_title = owner.get_by_text('Platform Zero private tone', exact=True).first.inner_text()
            with owner.expect_response(lambda response: native['itemId'] in response.url and
                ('/Audio/' in response.url or '/Videos/' in response.url) and
                response.status in (200,206), timeout=30000) as playback:
                owner.get_by_role('button', name=re.compile(r'^(?:play|play now)$',re.I)).click()
            response = playback.value
            a.require('audio/' in response.headers.get('content-type','').lower() or
                'video/' in response.headers.get('content-type','').lower(),
                'Official browser player did not receive the original item stream')
            outsider = browser.new_page(ignore_https_errors=False)
            a.limit_browser(outsider, host, request=request)
            outsider.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            outsider.locator('#txtUsername').fill(accounts['outsider']['username'])
            outsider.locator('#txtPassword').fill(accounts['outsider']['password'])
            outsider.locator('#btnManualLogin').click()
            outsider.locator('#btnManualLogin').wait_for(state='hidden', timeout=30000)
            outsider.goto(detail_url, wait_until='domcontentloaded', timeout=25000)
            outsider.get_by_text(re.compile('Access denied|Not found|Unauthorized|No access', re.I)).first.wait_for(timeout=20000)
            a.require(outsider.get_by_text('Platform Zero private tone', exact=True).count() == 0,
                'Restricted original item detail surfaced in other account browser')
        finally: browser.close()
    oracle = {'originalMediaTitle':media_title, 'itemId':native['itemId'],
        'ownerId':native['ownerId'],'outsiderId':native['outsiderId'],
        'audioSha256':native['audioSha256'], 'owner':accounts['owner']['username'],
        'outsider':accounts['outsider']['username']}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original browser media identity changed')
    return a.complete(request, oracle, {'ownerMediaTitle':media_title,
        'otherAccountMediaDenied':True}, 'jellyfin-browser')

if __name__ == '__main__': a.cli(execute)

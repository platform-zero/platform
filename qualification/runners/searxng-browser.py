#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

def execute(request):
    host = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'searxng' and invocation['variant'] == 'BROWSER' and
        invocation['surface'] == 'WEB' and request['url'] == 'https://' + host + '/',
        'Foreign browser site')
    if phase == 'RESTORE': a.startup(request, ['searxng-corpus-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign original browser oracle')
    a.qclient_gate(request, host)
    from playwright.sync_api import sync_playwright
    binary, args = a.chrome(context, host, phase, request=request)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, executable_path=binary, args=args)
        try:
            page = browser.new_page(ignore_https_errors=False)
            a.limit_browser(page, host, request=request)
            page.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            page.locator('input[name="q"]').fill('otter')
            page.locator('input[name="q"]').press('Enter')
            page.locator('article h3').first.wait_for(timeout=25000)
            titles = page.locator('article h3').all_inner_texts()
            matches = sorted(title.strip() for title in titles if 'Otter' in title)
            a.require(matches == ['Otter astronomy','Otter habitat'], 'Original browser FTS results not genuine')
            body = page.content()
            a.require('example.invalid/fixture/otter' in body and 'example.invalid/fixture/stars' in body,
                'Browser original search did not expose real private results')
            # Browser public-search input is allowed; CSV/private admin formats are not.
            denied = page.goto('https://' + host + '/search?q=otter&format=csv', timeout=25000)
            a.require(denied is not None and denied.status in (400,403,404),
                'Browser unauthorized export format was not denied')
        finally: browser.close()
    oracle = {'originalResults':matches, 'originalHosts':['example.invalid/fixture/otter',
        'example.invalid/fixture/stars']}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Browser original search oracle recreated')
    return a.complete(request, oracle, {'searchResults': matches, 'unauthorizedFormatStatus': denied.status},
        'searxng-browser')

def execute_appliance_browser(*args):
    import runpy
    a.require(args[0]['case'] == 'searxng--workflow--web--browser', 'Foreign appliance search case')
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](*args)

if __name__ == '__main__': a.cli(execute)

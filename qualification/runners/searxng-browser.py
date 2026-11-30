#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import re
from pathlib import Path
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

# Historical single-origin QClient adapter. The appliance dispatch below has
# a separate owner/SSO flow; this path must not stand in for that witness.
EXPECTED_ROWS = [['Otter astronomy', 'https://example.invalid/fixture/stars'],
                 ['Otter habitat', 'https://example.invalid/fixture/otter']]


def visible_rows(page):
    articles = page.locator('article')
    articles.first.locator('h3 a[href]').wait_for(state='visible', timeout=25000)
    a.require(articles.count() == len(EXPECTED_ROWS), 'Unexpected private result count')
    rows = []
    for article in articles.all():
        title = article.locator('h3')
        link = title.locator('a[href]')
        a.require(title.count() == 1 and link.count() == 1 and link.is_visible(), 'Ambiguous result link')
        rows.append([link.inner_text().strip(), link.evaluate('a => a.href')])
    rows.sort()
    a.require(rows == EXPECTED_ROWS, 'Original visible title/link pairs changed')
    return rows


def csv_refusal(response, url, page):
    a.require(response is not None and response.url == page.url == url and response.status == 403 and
              not response.from_service_worker and response.request.redirected_from is None and
              response.request.method == 'GET' and response.request.is_navigation_request() and
              response.frame == page.main_frame, 'Expected direct format refusal')
    headers = response.all_headers()
    size = headers.get('content-length', '')
    a.require(re.fullmatch(r'text/(?:plain|html)(?:;\s*charset=(?:utf-8|"utf-8"))?', headers.get('content-type',''), re.I) and
              not {'content-disposition','content-encoding','content-range','transfer-encoding'}.intersection(headers) and
              re.fullmatch(r'[1-9][0-9]{0,3}', size) and int(size) <= 4096, 'Unexpected format refusal representation')
    a.require(response.finished() is None and response.request.sizes()['responseBodySize'] == int(size),
              'Incomplete or unbounded format refusal')
    body = response.body()
    a.require(len(body) == int(size) and re.fullmatch(rb'(?:403 )?Forbidden(?:\r?\n)?', body), 'Unknown format refusal')
    return response.status


def execute(request):
    host = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'searxng' and invocation['variant'] == 'BROWSER' and
        invocation['surface'] == 'WEB' and request['url'] == 'https://' + host + '/',
        'Foreign browser site')
    if phase == 'RESTORE':
        a.require(request['sourceOracle'] == {'originalRows': EXPECTED_ROWS}, 'Missing paired INSTALL oracle')
        a.startup(request, ['searxng-corpus-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign original browser oracle')
    a.qclient_gate(request, host)
    from playwright.sync_api import sync_playwright
    binary, args = a.chrome(context, host, phase, request=request)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, executable_path=binary, args=args)
        try:
            page = browser.new_page(ignore_https_errors=False, accept_downloads=False, service_workers='block')
            a.limit_browser(page, host, request=request)
            home = page.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            a.require(home is not None and home.status == 200 and page.url == request['url'], 'Wrong search landing page')
            url = request['url'] + 'search'
            search = page.locator('input[name="q"]:visible')
            a.require(search.evaluate('(q, url) => q.form?.action === url && q.form.method === "post"', url),
                      'Expected native search form')
            search.fill('otter')
            with page.expect_response(lambda r: r.url == url and r.frame == page.main_frame and
                                      r.request.is_navigation_request() and r.request.method == 'POST') as reply:
                search.press('Enter')
            a.require(reply.value.status == 200 and reply.value.request.redirected_from is None, 'Private search failed')
            page.wait_for_url(url, wait_until='domcontentloaded')
            rows = visible_rows(page)
            # A format restriction, not evidence about a second human's permissions.
            csv = url + '?q=otter&format=csv'
            status = csv_refusal(page.goto(csv, timeout=25000), csv, page)
        finally: browser.close()
    oracle = {'originalRows': rows}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Browser original search oracle changed')
    return a.complete(request, oracle, {'searchResults': rows, 'unauthorizedFormatStatus': status},
        'searxng-browser')

def execute_appliance_browser(*args):
    import runpy
    a.require(args[0]['case'] == 'searxng--workflow--web--browser', 'Foreign appliance search case')
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](*args)

if __name__ == '__main__': a.cli(execute)

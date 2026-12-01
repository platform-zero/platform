'use strict';
// Reusable Chromium boundary. Case code supplies origins and the per-hop application policy.
const need = value => { if (!value) throw Error('browser contract refused'); };
const parsed = raw => {
    const u = new URL(raw);
    need(u.protocol === 'https:' && !u.username && !u.password && !u.port && !u.hash);
    return u;
};
const one = (q, key, value) => q.getAll(key).length === 1 && q.get(key) === value;
const cleanURL = url => url.split('#', 1)[0];

async function launch(modulePath, binary, origins) {
    const { chromium } = require(modulePath);
    const hosts = origins.map(origin => {
        const u = parsed(origin);
        need(u.origin === origin && /^[a-z0-9-]+\.p0\.home\.arpa$/.test(u.hostname));
        return u.hostname;
    });
    need(new Set(hosts).size === hosts.length && hosts.length > 0);
    return chromium.launch({ executablePath: binary, headless: true, chromiumSandbox: true,
        args: ['--no-proxy-server', '--disable-quic', '--no-referrers',
            '--host-resolver-rules=' + hosts.map(h => 'MAP ' + h + ' 127.0.0.1').concat('MAP * ~NOTFOUND').join(', ')] });
}

async function fresh(browser, origins, issuerOrigin, policy, action, options = null) {
    const davAuthorization = options?.sogoDav ?? null;
    const groupware = 'https://groupware.p0.home.arpa';
    const nativeDav = davAuthorization !== null;
    need(!nativeDav || (typeof davAuthorization === 'function' && issuerOrigin === null &&
        origins.length === 1 && origins[0] === groupware));
    const ctx = await browser.newContext({ ignoreHTTPSErrors: false, acceptDownloads: false,
        serviceWorkers: 'block' });
    const allowed = new Set(origins);
    try {
        ctx.setDefaultTimeout(15000);
        ctx.setDefaultNavigationTimeout(25000);
        need((await ctx.cookies()).length === 0);
        await ctx.routeWebSocket('**/*', ws => ws.close());
        const page = await ctx.newPage();
        let unexpected = false;
        ctx.on('page', popup => {
            if (popup !== page) { unexpected = true; void popup.close().catch(() => {}); }
        });
        page.on('download', () => { unexpected = true; });
        // Context route covers new targets. It is NOT the redirect guard: Playwright
        // only calls route handlers for the first URL of a redirect chain.
        await ctx.route('**/*', async route => {
            let ok = false;
            try {
                const req = route.request();
                const u = parsed(req.url());
                const f = req.frame();
                ok = allowed.has(u.origin) && f.page() === page &&
                    (f === page.mainFrame() || u.origin === issuerOrigin);
            } catch (_) { /* closed by default */ }
            if (!(ok ? await route.continue().then(() => true, () => false) :
                await route.abort().then(() => true, () => false))) unexpected = true;
        });
        // Chromium Fetch request interception pauses every main-target HTTP hop,
        // including server redirects (and handles the same-origin issuer iframes).
        const cdp = await ctx.newCDPSession(page);
        const { frameTree } = await cdp.send('Page.getFrameTree');
        const root = frameTree.frame.id;
        cdp.on('Fetch.requestPaused', async event => {
            const { requestId, request, resourceType, frameId, redirectedRequestId } = event;
            let ok = false;
            let headers;
            try {
                const u = parsed(request.url);
                const entries = Object.entries(request.headers);
                const auth = entries.some(([k]) => /^(authorization|proxy-authorization)$/i.test(k));
                const main = frameId === root;
                const args = [u, request.method, resourceType, main, request.postData];
                const types = nativeDav ? entries.filter(([name]) => /^content-type$/i.test(name)) : [];
                ok = allowed.has(u.origin) && (!auth || u.origin === issuerOrigin) &&
                    (nativeDav ? main && types.length <= 1 &&
                        await policy(...args, types[0]?.[1] ?? '') === true : policy(...args) === true);
                // Never propagate a callback URL or session parameters as Referer.
                headers = entries.filter(([name]) => !/^referer$/i.test(name))
                    .map(([name, value]) => ({ name, value }));
                headers.push({name: 'Referer', value: ''});
                if (ok && nativeDav && u.pathname.startsWith('/SOGo/dav/')) {
                    // Only this main-frame, non-redirect GET/PROPFIND may carry the
                    // current native actor's credential. Never reuse a browser header.
                    ok = !redirectedRequestId && !u.search && ['GET','PROPFIND'].includes(request.method);
                    if (ok) {
                        const value = davAuthorization(u, request.method);
                        ok = typeof value === 'string' && /^Basic [A-Za-z0-9+/]{1,128}={0,2}$/.test(value);
                        if (ok) headers.push({name: 'Authorization', value});
                    }
                }
            } catch (_) { /* closed by default */ }
            try {
                if (ok) await cdp.send('Fetch.continueRequest', { requestId, headers });
                else await cdp.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' });
            } catch (_) { /* a navigation may have cancelled a resource */ }
        });
        await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
        const result = await action(page, ctx);
        need(!unexpected && ctx.pages().length === 1);
        return result;
    } finally { await ctx.close(); }
}

// Fill only inside a document-anchored native issuer form. Recheck the resolved
// form action after filling; the per-hop guard independently allows only one POST.
async function nativeSubmit(page, selector, documentURL, actionOK, values, arm) {
    const form = page.locator(selector);
    await form.waitFor({state: 'visible'});
    const check = () => form.evaluate(f => ({ doc: f.ownerDocument.URL, url: f.action, method: f.method, target: f.target }));
    const before = await check();
    need(before.doc === documentURL && before.method === 'post' && ['', '_self'].includes(before.target) && actionOK(before.url));
    const submit = form.locator('input[type=submit], button[type=submit]');
    need(await submit.count() === 1 && await submit.evaluate(el => !['formaction','formmethod','formtarget'].some(a => el.hasAttribute(a))));
    // Evaluate once, in the actual document, with the origin/action guard in the
    // same JS task as the field writes. A raced document cannot receive the values.
    await form.evaluate((f, { before, values }) => {
        if (f.ownerDocument.URL !== before.doc || f.action !== before.url || f.method !== before.method || f.target !== before.target)
            throw Error('form changed');
        const fields = Object.keys(values).map(name => {
            const nodes = f.querySelectorAll('input[name="' + name + '"]');
            if (nodes.length !== 1 || nodes[0].form !== f || nodes[0].disabled || nodes[0].readOnly || !nodes[0].getClientRects().length)
                throw Error('unexpected native input');
            return nodes[0];
        });
        for (const field of fields) field.value = values[field.name];
    }, { before, values });
    arm(before.url);
    await submit.click();
}
module.exports = { need, parsed, one, cleanURL, launch, fresh, nativeSubmit };

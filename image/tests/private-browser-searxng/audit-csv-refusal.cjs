'use strict';
// Exercise the active guest run() CSV stages with only in-memory Playwright doubles.
// Red on the baseline; the proposal check runs this same file on temporary copies.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const test = require('node:test');
const path = require.resolve('../../../qualification/runners/guest_searxng.cjs');
const source = fs.readFileSync(path, 'utf8');
const begin = source.indexOf("stage = 'csv-get-refusal';");
const end = source.indexOf("stage = 'edge-session-readback';", begin);
assert.ok(begin > 0 && end > begin);
const stages = new vm.Script(source + '\n(async () => {' + source.slice(begin, end) + '})()');
const search = 'https://websearch.p0.home.arpa/search', form = 'q=otter&format=csv';
const csv = search + '?' + form;
const deny = {status:403, body:'Forbidden'};

async function check(get, post) {
    const frame = {};
    const response = (r, method) => {
        const bytes = Buffer.from(r.body);
        const h = {'content-type':'text/plain', 'content-length':String(bytes.length), ...r.headers};
        for (const key of Object.keys(h)) if (h[key] === null) delete h[key];
        const url = method === 'GET' ? csv : search;
        return {url: () => r.url ?? url, fromServiceWorker: () => !!r.worker, status: () => r.status, headers: () => h, allHeaders: async () => h,
            request: () => ({frame: () => frame, method: () => method, redirectedFrom: () => r.from ?? null,
                isNavigationRequest: () => method === 'GET', postData: () => form,
                sizes: async () => ({responseBodySize:r.actual ?? bytes.length})}),
            finished: async () => r.finish ?? null, body: async () => {
                assert.ok(!r.noRead, 'must not copy a response without an established bound');
                return bytes;
            }};
    };
    let navs = 0, posts = 0;
    const page = {
        mainFrame: () => frame, url: () => csv,
        goto: async target => { assert.equal(target, csv); navs++; return response(get, 'GET'); },
        waitForLoadState: async state => assert.equal(state, 'domcontentloaded'),
        waitForResponse: async pred => { const r = response(post, 'POST'); assert.ok(pred(r)); return r; },
        locator: selector => { assert.equal(selector, 'article h3'); return {count: async () => 0}; },
        evaluate: (fn, arg) => fn(arg),
    };
    const fetch = async (target, opts) => {
        assert.equal(target, search);
        assert.equal(opts.method, 'POST');
        assert.equal(opts.credentials, 'same-origin');
        assert.equal(opts.redirect, 'error');
        assert.equal(opts.body.toString(), form);
        posts++;
        return {url:post.fetchURL ?? search, redirected:post.redirected ?? false,
            status:post.status, headers:new Headers(response(post, 'POST').headers())};
    };
    await stages.runInNewContext({module:{exports:{}}, require:createRequire(path), URLSearchParams, page, fetch});
    assert.equal(navs, 1); assert.equal(posts, 1);
}

for (const [label, r] of [['plain', deny], ['status phrase', {...deny, body:'403 Forbidden\n',
    headers:{'content-type':'text/html; charset=utf-8'}}]]) {
    test('direct GET and POST clean 403: ' + label, () => check(r, r));
}
const refused = {message:'browser contract refused'};
for (const method of ['GET', 'POST']) {
    for (const [name, change] of [
        ['403 with title', {body:'Forbidden\nOtter habitat'}],
        ['403 with destination', {body:'https://example.invalid/fixture/stars'}],
        ['synthetic server markup is not a shipped contract', {body:'<p>CSV refused</p>'}],
        ['service worker substitute', {worker:true, noRead:true}],
        ['unknown HTML', {body:'<p>unrecognized</p>'}],
        ['invalid UTF-8', {body:Buffer.from([255])}],
        ...[200, 400, 404].map(status => ['status ' + status, {status, noRead:true}]),
        ['CSV MIME', {headers:{'content-type':'text/csv'}, noRead:true}],
        ['empty disposition', {headers:{'content-disposition':''}, noRead:true}],
        ['attachment', {headers:{'content-disposition':'attachment'}, noRead:true}],
        ['missing length', {headers:{'content-length':null}, noRead:true}],
        ['conflicting lengths', {headers:{'content-length':'9, 10'}, noRead:true}],
        ['oversized length', {headers:{'content-length':'4097'}, noRead:true}],
        ['compressed', {headers:{'content-encoding':'gzip'}, noRead:true}],
        ['ambiguous framing', {headers:{'transfer-encoding':'chunked'}, noRead:true}],
        ['unfinished', {finish:new Error('incomplete'), noRead:true}],
        ['transfer size mismatch', {actual:99999, noRead:true}],
        ['body length mismatch', {headers:{'content-length':'8'}, actual:8}],
        ['redirect chain', {from:{}, noRead:true}],
    ]) {
        const r = {...deny, ...change};
        test(method + ': reject ' + name, () => assert.rejects(method === 'GET' ? check(r, deny) : check(deny, r), refused));
    }
}
test('GET: reject wrong final URL', () => assert.rejects(check({...deny, url:search}, deny), refused));
test('POST: reject wrong fetch URL', () => assert.rejects(check(deny, {...deny, fetchURL:csv}), refused));
test('POST: reject redirected fetch', () => assert.rejects(check(deny, {...deny, redirected:true}), refused));

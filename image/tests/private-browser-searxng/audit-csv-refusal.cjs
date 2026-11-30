'use strict';
// Coordinator reproducer for the pinned guest adapter. No Chromium, HTTP server,
// login, phase runner, private inputs or receipts. Run explicitly (expected red).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const test = require('node:test');
const path = require.resolve('../../../qualification/runners/guest_searxng.cjs');
const source = fs.readFileSync(path, 'utf8');
// run() doesn't export the denial check. Isolate its actual lexical block, not
// a copy of DENIED or the predicates. Replace with a normal import on extraction.
const begin = source.indexOf("stage = 'csv-get-refusal';");
const end = source.indexOf("stage = 'edge-session-readback';", begin);
assert.ok(begin > 0 && end > begin);

function check(get, post) {
    const url = 'https://websearch.p0.home.arpa/search?q=otter&format=csv';
    const rows = [['Otter astronomy', 'https://example.invalid/fixture/stars'],
                  ['Otter habitat', 'https://example.invalid/fixture/otter']];
    const page = {
        goto: async target => {
            assert.equal(target, url);
            return { url: () => url, status: () => get.status, headers: () => ({'content-type':'text/plain'}),
                body: async () => Buffer.from(get.body), request: () => ({redirectedFrom: () => null}) };
        },
        locator: () => ({count: async () => 0}), // plain text has no article headings
        evaluate: (fn, arg) => fn(arg),
    };
    const fetch = async (target, opts) => {
        assert.equal(target, url.split('?')[0]);
        assert.equal(opts.method, 'POST');
        assert.equal(opts.body.toString(), 'q=otter&format=csv');
        return new Response(post.body, {status: post.status, headers: {'content-type':'text/plain'}});
    };
    return vm.runInNewContext(source + '\n(async () => {' + source.slice(begin, end) + '})()',
        { module: {exports:{}}, require: createRequire(path), URLSearchParams, page, rows, fetch, Buffer });
}

const deny = {status: 403, body: 'Forbidden'};
const leak = {status: 403, body: 'Otter habitat,https://example.invalid/fixture/otter'};
test('direct 403 without results is a refusal', () => check(deny, deny));
for (const [name, get, post] of [['GET data on error', leak, deny], ['POST data on error', deny, leak],
    ['missing POST endpoint', deny, {status:404, body:'Not Found'}]]) {
    test(name + ' must not count as format denial', () =>
        assert.rejects(check(get, post), {message:'browser contract refused'}));
}

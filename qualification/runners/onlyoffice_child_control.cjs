'use strict';
// Isolated proposal control for guest_multi_origin.fresh, not an appliance driver.
// No browser, CDP connection, TLS, network or credentials. Exercise the actual
// context route callback: even a policy-approved Office asset is currently aborted.
const assert = require('node:assert/strict');
const {fresh} = require('./guest_multi_origin.cjs');
const files = 'https://files.p0.home.arpa', office = 'https://office.p0.home.arpa';
const auth = 'https://auth.p0.home.arpa';
const doc = files + '/lib/00000000-0000-0000-0000-000000000001/file/test.docx';
const editor = office + '/web-apps/apps/documenteditor/main/index.html';
const asset = office + '/sdkjs/word/sdk-all.js';
async function decision(optIn, childURL) {
    let handler, outcome;
    const root = {url: () => doc};
    const page = {mainFrame: () => root, on() {}};
    const child = {page: () => page, url: () => childURL, parentFrame: () => root};
    const ctx = {setDefaultTimeout() {}, setDefaultNavigationTimeout() {}, cookies: async () => [],
        routeWebSocket() {}, newPage: async () => page, on() {}, route: (_, h) => { handler = h; },
        newCDPSession: async () => ({on() {}, send: async () => ({frameTree: {frame: {id: 'main'}}})}),
        pages: () => [page], close() {}};
    const request = {url: () => asset, method: () => 'GET', frame: () => child};
    await fresh({newContext: async () => ctx}, [files, office, auth], auth, () => true, async () => {
        await handler({request: () => request, abort: async () => { outcome = 'blocked'; },
            continue: async () => { outcome = 'allowed'; }});
    }, optIn ? {allowChildRequest: req => req.method() === 'GET' && req.url() === asset &&
        req.frame().url() === editor && req.frame().parentFrame() === root && root.url() === doc} : undefined);
    return outcome;
}
(async () => {
    assert.equal(await decision(false, editor), 'blocked'); // preserve every existing consumer
    assert.equal(await decision(true, files + '/other'), 'blocked');
    assert.equal(await decision(true, editor), 'allowed', 'selected Office child asset blocked');
})().catch(err => { console.error(err.message); process.exitCode = 1; });

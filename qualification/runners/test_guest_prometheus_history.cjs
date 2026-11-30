'use strict';
// Synthetic page double only: no Playwright import, files, clock, sockets or product.
const assert = require('node:assert/strict');
const test = require('node:test');
const {originalWindow, recoveredWindow} = require('./guest_prometheus_history.cjs');
const end = 1800000000, origin = 'https://prometheus.p0.home.arpa';
const selector = 'process_start_time_seconds{instance="prometheus:9090",job="prometheus"}';
const metric = {__name__: 'process_start_time_seconds', job: 'prometheus', instance: 'prometheus:9090'};
const points = [[end - 20.1, '1799999300.3'], [end - 5.1, '1799999300.3']];

function page(opts = {}) {
    const values = opts.values ?? points;
    const label = opts.label ?? selector;
    const cell = opts.cell ?? values.map(([t, v]) => `${v} @${t}`).join('\n');
    const rows = {
        filter: () => ({waitFor: async () => {}}), count: async () => opts.rowCount ?? 1,
        locator: s => { assert.equal(s, 'td:visible'); return {allInnerTexts: async () => [label, cell]}; },
    };
    let predicate, resolve, reject, expression, tab = false;
    return {
        url: () => (opts.origin ?? origin) + '/query',
        waitForResponse: fn => new Promise((yes, no) => { predicate = fn; resolve = yes; reject = no; }),
        locator(s) {
            if (s === 'table:visible tbody tr:visible') return rows;
            assert.equal(s, '.cm-content[contenteditable="true"]');
            return {fill: async q => { assert.ok(tab); expression = q; }};
        },
        getByRole(role, by) {
            assert.equal(by.exact, true);
            if (role === 'tab') return {click: () => { assert.equal(by.name, 'Table'); tab = true; }};
            assert.equal(role, 'button'); assert.equal(by.name, 'Execute');
            return {click() {
                assert.equal(expression, `${selector}[60s] @ ${opts.expectedEnd ?? end}`);
                const params = new URLSearchParams({query: opts.wireQuery ?? expression});
                const post = opts.method === 'POST';
                const req = {url: () => (opts.apiOrigin ?? origin) + '/api/v1/query' + (post ? '' : '?' + params),
                    method: () => post ? 'POST' : 'GET', headers: () => ({'content-type': 'application/x-www-form-urlencoded'}),
                    postData: () => params.toString()};
                if (!predicate({request: () => req})) return reject(Error('no matching UI request'));
                resolve({status: () => 200, json: async () => ({status: 'success', data: {resultType: 'matrix',
                    result: [{metric: opts.metric ?? metric, values}]}})});
            }};
        },
    };
}

test('Execute a held window in Table; both recovery reads consume only that window', async () => {
    const held = await originalWindow(page(), end);
    await recoveredWindow(page(), held);
    await recoveredWindow(page({method: 'POST'}), held);
});

test('API is not UI: absent/wrong/ambiguous rendered series or pairs cannot witness history', async () => {
    for (const bad of [{label: 'label shown only in editor'}, {cell: 'no data'}, {rowCount: 2},
        {cell: points.map(([,v]) => `${v} @${end}`).join(' ')}]) {
        await assert.rejects(originalWindow(page(bad), end), /visible|Visible/);
    }
});

test('wrong origin, unanchored query, foreign series and out-of-window scrapes fail', async () => {
    for (const [bad, reason] of [[{origin: 'https://metrics.datamancy.net'}, /guest query page/],
        [{apiOrigin: 'https://auth.p0.home.arpa'}, /no matching UI request/],
        [{wireQuery: selector + '[60s]'}, /no matching UI request/],
        [{metric: {...metric, instance: 'other:9090'}}, /Wrong historical series/],
        [{values: [[end - 60, points[0][1]], points[1]]}, /out of window/],
        [{values: [points[0], [end + 1, points[1][1]]]}, /out of window/]]) {
        await assert.rejects(originalWindow(page(bad), end), reason);
    }
});

test('matching UI and API with same values but different raw scrapes is not recovery', async () => {
    const held = await originalWindow(page(), end);
    await assert.rejects(recoveredWindow(page({values: points.map(([t, v]) => [t + 1, v])}), held), /differs from INSTALL/);
    // Even if both windows contain identical points, their boundaries are not interchangeable.
    await assert.rejects(recoveredWindow(page({expectedEnd: end + 1}), {...held, end: end + 1}), /differs from INSTALL/);
    await assert.rejects(recoveredWindow(page(), null), /Missing held INSTALL/);
});

test('phase resource uses the guest response Date only once, not the reboot/restore clock', async () => {
    const {readResource}=require('./guest_prometheus_phase.cjs');
    function resource(first, opts={}) {
        const p=page(opts), frame={}; p.mainFrame=()=>frame;
        p.goto=async url=>({url:()=>url, status:()=>200, fromServiceWorker:()=>false,
            request:()=>({method:()=>'GET',isNavigationRequest:()=>true,frame:()=>frame,redirectedFrom:()=>null}),
            headerValue:k=>{assert.ok(first);assert.equal(k,'date');return new Date(end*1000).toUTCString();}});
        return p;
    }
    const gate={history:t=>assert.equal(t,end)};
    const window=await readResource(resource(true),gate,'operator',true,null);
    assert.deepEqual(window.samples,points);assert.equal(window.series,selector);
    for (const phase of ['reboot','restore']) {
        assert.deepEqual(await readResource(resource(false),gate,'operator',false,{window}),window,phase);
        await assert.rejects(readResource(resource(false,{values:points.map(([t,v])=>[t+1,v])}),gate,'operator',false,{window}));
    }
});

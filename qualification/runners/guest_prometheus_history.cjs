'use strict';
// Read-only UI step, not a phase driver. Caller owns admitted page, original
// operator identity, guest clock, stopped-source custody and network guards.
const { createHash } = require('node:crypto');
const ORIGIN = 'https://prometheus.p0.home.arpa';
const SERIES = 'process_start_time_seconds{instance="prometheus:9090",job="prometheus"}';
const WINDOW = 60; // Four 15s scrape intervals; range selectors are (start, end].

function need(ok, reason) { if (!ok) throw new Error(reason); }
function expression(end) {
    need(Number.isSafeInteger(end) && /^[1-9]\d{9}$/.test(String(end)), 'Expected original guest epoch seconds');
    return `${SERIES}[${WINDOW}s] @ ${end}`;
}

function matchesQuery(req, end) {
    const u = new URL(req.url());
    if (u.origin !== ORIGIN || u.pathname !== '/api/v1/query' || u.username || u.password) return false;
    let params = u.searchParams;
    if (req.method() === 'POST' && !u.search &&
        req.headers()['content-type']?.split(';')[0] === 'application/x-www-form-urlencoded') {
        params = new URLSearchParams(req.postData());
    } else if (req.method() !== 'GET') return false;
    return params.getAll('query').length === 1 && params.get('query') === expression(end);
}

function compareTable(end, matrix, cells) {
    const query = expression(end);
    const rows = matrix?.data?.result;
    need(matrix?.status === 'success' && matrix.data.resultType === 'matrix' &&
        !matrix.warnings?.length && rows?.length === 1, 'Expected one historical matrix series');
    const {metric, values} = rows[0];
    need(metric && Object.keys(metric).length === 3 && metric.__name__ === 'process_start_time_seconds' &&
        metric.instance === 'prometheus:9090' && metric.job === 'prometheus', 'Wrong historical series');
    need(Array.isArray(values) && values.length >= 2 && values.length <= 8, 'Need bounded original scrape history');
    need(cells.length === 2 && /^process_start_time_seconds\{\s*instance="prometheus:9090",\s*job="prometheus"\s*\}$/.test(cells[0].trim()),
        'Historical series missing from visible result row');
    // Match the entire value cell, not text in the editor, a legend, another
    // panel or a page-wide "42". No target-relative time or lookback fallback.
    const pairs = cells[1].trim().split(/\s+/).join(' ').replace(/@ /g, '@');
    let previous = end - WINDOW;
    const expected = values.map(pair => {
        need(Array.isArray(pair) && pair.length === 2, 'Malformed matrix point');
        const [ts, value] = pair;
        need(Number.isFinite(ts) && previous < ts && ts <= end && typeof value === 'string' &&
            /^[1-9]\d{9}(?:\.\d{1,9})?$/.test(value) && Number(value) <= ts,
            'Sample out of window/order or invalid process start');
        previous = ts;
        return `${value} @${ts}`;
    });
    need(pairs === expected.join(' '), 'Visible historical samples differ from query response');
    // Private INSTALL oracle, not printable evidence. Keep raw scrape times, not evaluation steps.
    return {end, series: SERIES, samples: values,
        sha256: createHash('sha256').update(JSON.stringify([ORIGIN, query, values])).digest('hex')};
}

async function readTable(page, end) {
    const query = expression(end);
    const atQuery = () => {
        const url = new URL(page.url());
        return url.origin === ORIGIN && url.pathname === '/query' && !url.username && !url.password;
    };
    need(atQuery(), 'Expected signed-in guest query page');
    await page.getByRole('tab', {name: 'Table', exact: true}).click();
    await page.locator('.cm-content[contenteditable="true"]').fill(query);
    const [response] = await Promise.all([
        page.waitForResponse(r => matchesQuery(r.request(), end)),
        page.getByRole('button', {name: 'Execute', exact: true}).click(),
    ]);
    need(response.status() === 200 && atQuery(), 'Guest UI query failed');
    const matrix = await response.json();
    const rows = page.locator('table:visible tbody tr:visible');
    await rows.filter({hasText: 'process_start_time_seconds'}).waitFor({state: 'visible'});
    need(await rows.count() === 1 && atQuery(), 'Missing or ambiguous visible query result');
    return compareTable(end, matrix, await rows.locator('td:visible').allInnerTexts());
}

async function originalWindow(page, guestEnd) {
    return readTable(page, guestEnd);
}
async function recoveredWindow(page, held) {
    need(held && /^[a-f0-9]{64}$/.test(held.sha256), 'Missing held INSTALL window');
    const read = await readTable(page, held.end);
    need(held.series === SERIES && read.sha256 === held.sha256 &&
        JSON.stringify(read.samples) === JSON.stringify(held.samples), 'Recovered window differs from INSTALL');
}
module.exports = {originalWindow, recoveredWindow, expression, ORIGIN, SERIES};

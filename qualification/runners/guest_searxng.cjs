'use strict';
const { createHash } = require('node:crypto');
const { need, parsed, one, cleanURL, launch, fresh, nativeSubmit } = require('./guest_multi_origin.cjs');
const APP = 'https://websearch.p0.home.arpa';
const AUTH = 'https://auth.p0.home.arpa';
const EDGE = 'https://keycloak-auth.p0.home.arpa';
const ORIGINS = [AUTH, EDGE, APP];
const REALM = '/realms/p0v3';
const OIDC = REALM + '/protocol/openid-connect/';
const ACCOUNT = AUTH + REALM + '/account/';
const CALLBACK = EDGE + '/oauth2/callback';
const HOME = APP + '/';
const SEARCH = APP + '/search';
const ANON = SEARCH + '?q=otter';
const CSV = ANON + '&format=csv';
const LOGIN = '#kc-form-login';
const DENIED = [400, 403, 404];
const safeOpaque = /^[A-Za-z0-9._~+/=-]{1,4096}$/;
let stage = 'launch';

function opaque(q, name) { return safeOpaque.test(q.get(name) ?? '') && q.getAll(name).length === 1; }
function authorization(u, client, callback, entry) {
    const q = u.searchParams;
    const state = q.get('state') ?? '';
    // oauth2-proxy's unencoded state is nonce:original-return-URL; it can
    // also encode the complete state. In either case the callback echoes it.
    const suffix = ':' + entry;
    const validState = opaque(q, 'state') || (entry && q.getAll('state').length === 1 &&
        state.endsWith(suffix) && safeOpaque.test(state.slice(0, -suffix.length)));
    return u.origin === AUTH && u.pathname === OIDC + 'auth' &&
        one(q, 'client_id', client) && one(q, 'redirect_uri', callback) &&
        one(q, 'response_type', 'code') && validState &&
        one(q, 'code_challenge_method', 'S256') && q.getAll('code_challenge').length === 1 &&
        /^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge') ?? '') &&
        (client !== 'p0v3-edge' || (q.getAll('scope').length === 1 &&
            q.get('scope').split(' ').sort().join(' ') === 'email groups openid profile')) &&
        !['request', 'request_uri', 'kc_action'].some(k => q.has(k));
}
function authn(raw) {
    const u = parsed(raw);
    return continuation(u) && opaque(u.searchParams, 'session_code');
}
function continuation(u) {
    return u.origin === AUTH && u.pathname === REALM + '/login-actions/authenticate' &&
        one(u.searchParams, 'client_id', 'p0v3-edge') && opaque(u.searchParams, 'execution') &&
        opaque(u.searchParams, 'tab_id') && [...u.searchParams.keys()].every(k =>
            ['client_id', 'execution', 'tab_id', 'session_code', 'client_data'].includes(k));
}
function codeReturn(u, target, state) {
    const q = u.searchParams;
    return u.origin + u.pathname === target && !u.hash && state !== null &&
        opaque(q, 'code') && one(q, 'state', state) &&
        (!q.has('iss') || one(q, 'iss', AUTH + REALM)) &&
        (!q.has('session_state') || opaque(q, 'session_state')) &&
        [...q.keys()].every(k => ['code', 'state', 'iss', 'session_state'].includes(k));
}

function validCallback(u, state) { return codeReturn(u, CALLBACK, state); }

// A second, independent authorization: the stock account console uses query-mode
// SSO. Admit exactly its own state-bound return and matching PKCE exchange once.
// The edge callback, account return and verifier never enter the evidence packet.
function accountSSO() {
    let phase = 'entry', state = null, challenge, code;
    return (u, method, isDoc, body) => {
        if (method === 'GET' && isDoc) {
            if (phase === 'entry' && u.href === ACCOUNT) { phase = 'authorize'; return true; }
            if (phase === 'authorize' && authorization(u, 'account-console', ACCOUNT) &&
                (!u.searchParams.has('response_mode') || one(u.searchParams, 'response_mode', 'query'))) {
                state = u.searchParams.get('state'); challenge = u.searchParams.get('code_challenge');
                phase = 'return'; return true;
            }
            if (phase === 'return' && codeReturn(u, ACCOUNT, state)) {
                code = u.searchParams.get('code'); state = null; phase = 'exchange'; return true;
            }
        }
        if (phase !== 'exchange' || method !== 'POST' || isDoc || u.href !== AUTH + OIDC + 'token') return false;
        const q = new URLSearchParams(body), verifier = q.get('code_verifier') ?? '';
        if (!one(q, 'client_id', 'account-console') || !one(q, 'grant_type', 'authorization_code') ||
            !one(q, 'redirect_uri', ACCOUNT) || !one(q, 'code', code) || !one(q, 'code_verifier', verifier) ||
            !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || createHash('sha256').update(verifier).digest('base64url') !== challenge) return false;
        phase = 'spent'; code = challenge = null; return true;
    };
}

function gate(entry, mode) {
    let hop = 'entry', state = null, armed = null;
    const account = accountSSO();
    let callbacks = 0, loginPosts = 0, completed = false, issuerReadback = false;
    return {
        arm(url) { need(mode === 'owner' && hop === 'login' && !armed && loginPosts < 2); armed = url; },
        complete() { need(mode === 'owner' && loginPosts === 2 && callbacks === 1 && hop === 'returned'); completed = true; },
        readback() { need(completed && !issuerReadback); issuerReadback = true; },
        isCallback(raw) { return callbacks === 1 && validCallback(parsed(raw), state); },
        policy(u, method, type, main, body) {
            const isDoc = type === 'Document';
            if (u.origin === APP) {
                if (issuerReadback) return false;
                if (hop === 'returned' && method === 'GET' && !isDoc && (/^\/static\//.test(u.pathname) || u.pathname === '/favicon.ico')) return true;
                if (!main) return false;
                if (method === 'GET' && isDoc && hop === 'entry' && u.href === entry) { hop = 'start'; return true; }
                if (method === 'GET' && isDoc && hop === 'callback' && u.href === entry) { hop = 'returned'; return true; }
                if (!completed) return false;
                if (method === 'GET' && isDoc) return [HOME, CSV].includes(u.href);
                const q = new URLSearchParams(body);
                return method === 'POST' && u.href === SEARCH && one(q, 'q', 'otter') &&
                    (isDoc ? !q.has('format') || one(q, 'format', 'html') : one(q, 'format', 'csv'));
            }
            if (u.origin === EDGE && main && isDoc && method === 'GET') {
                if (hop === 'start' && u.pathname === '/oauth2/start' && one(u.searchParams, 'rd', entry) &&
                    [...u.searchParams.keys()].every(k => k === 'rd')) return true;
                if (mode === 'owner' && hop === 'login' && loginPosts === 2 && validCallback(u, state)) {
                    callbacks++; hop = 'callback'; return true;
                }
                return false;
            }
            if (u.origin !== AUTH) return false;
            if (method === 'GET' && !isDoc && (/^\/resources\//.test(u.pathname) || u.pathname === '/favicon.ico')) return true;
            if (mode === 'probe') return false;
            if (method === 'GET' && main && isDoc && hop === 'start' && authorization(u, 'p0v3-edge', CALLBACK, entry)) {
                state = u.searchParams.get('state'); hop = 'login'; return true;
            }
            if (mode === 'owner' && method === 'GET' && main && isDoc && hop === 'login' &&
                loginPosts === 1 && continuation(u)) return true;
            if (method === 'POST' && main && isDoc && hop === 'login' && u.href === armed && authn(u.href)) {
                armed = null; loginPosts++; return true;
            }
            // Same issuer browser SSO, NO second credential form. Only the stock
            // account console redeems its own code; never redeem the gateway code.
            if (!issuerReadback) return false;
            if (main && account(u, method, isDoc, body)) return true;
            if (method === 'GET' && u.pathname === REALM + '/.well-known/openid-configuration') return true;
            if (method === 'GET' && ['login-status-iframe.html', 'login-status-iframe.html/init',
                    '3p-cookies/step1.html','3p-cookies/step2.html'].some(p => u.pathname === OIDC + p)) return true;
            return false;
        },
    };
}

async function loginPage(page, entry) {
    const response = await page.goto(entry, {waitUntil: 'domcontentloaded'});
    need(response?.status() === 200 && authorization(parsed(page.url()), 'p0v3-edge', CALLBACK, entry));
    // An actual HTTP denial/redirect at the entry is required, rather than a
    // public 200 result page that subsequently navigates to a login screen.
    let first = response.request();
    for (let hops = 0; first.redirectedFrom(); hops++) {
        need(hops < 2);
        first = first.redirectedFrom();
    }
    need(first.url() === entry && first.method() === 'GET' &&
        [301, 302, 303, 307, 308].includes((await first.response())?.status()));
    await page.locator(LOGIN).waitFor({state: 'visible'});
    const form = page.locator(LOGIN);
    need(authn(await form.evaluate(f => f.action)) && await form.locator('input[name=username]').inputValue() === '');
    return page.url();
}

async function run(browser, receive, emit) {
    const creds = await receive();
    need(creds.username === 'labowner' && /^[a-f0-9]{64}$/.test(creds.password));
    const owner = gate(HOME, 'owner');
    const observation = await fresh(browser, ORIGINS, AUTH, owner.policy, async page => {
        stage = 'edge-login';
        const entry = await loginPage(page, HOME);
        await nativeSubmit(page, LOGIN, entry, authn, { username: creds.username, password: creds.password }, owner.arm);
        stage = 'edge-otp';
        const otpForm = page.locator('#kc-otp-login-form');
        await otpForm.waitFor({state: 'visible'});
        const otpDoc = page.url();
        need(continuation(parsed(otpDoc)));
        emit({ otpPrompt: true });
        const { otp } = await receive();
        need(/^[0-9]{6}$/.test(otp));
        stage = 'edge-callback';
        const [home] = await Promise.all([
            page.waitForResponse(r => {
                const req = r.request();
                if (!req.isNavigationRequest() || r.frame() !== page.mainFrame()) return false;
                if (req.method() === 'POST') return r.status() === 200 && authn(r.url());
                if (req.method() !== 'GET') return false;
                if (owner.isCallback(r.url())) return [403, 500, 502, 503, 504].includes(r.status());
                const from = req.redirectedFrom();
                return r.url() === HOME && from && owner.isCallback(from.url()) &&
                    [200, 403, 502, 503, 504].includes(r.status());
            }),
            nativeSubmit(page, '#kc-otp-login-form', otpDoc, authn, { otp }, owner.arm),
        ]);
        // A real failure from the original state-bound callback is diagnostic only.
        // Don't read the response body, publish its URL, or retry the one-time code.
        if (home.request().method() === 'POST') { stage = 'edge-otp-no-redirect'; need(false); }
        if (owner.isCallback(home.url())) {
            stage = home.status() === 500 ? 'edge-callback-http-500' : 'edge-callback-refused'; need(false);
        }
        if (home.status() !== 200) {
            stage = home.status() === 403 ? 'edge-return-forbidden' : 'edge-return-unavailable'; need(false);
        }
        await page.waitForURL(HOME);
        owner.complete();
        stage = 'ui-search';
        const search = page.locator('input[name="q"]:visible');
        need(await search.evaluate(el => el.form?.action === 'https://websearch.p0.home.arpa/search' && el.form.method === 'post'));
        await search.fill('otter');
        const [response] = await Promise.all([
            page.waitForResponse(r => r.url() === SEARCH && r.request().isNavigationRequest() && r.request().method() === 'POST'),
            search.press('Enter'),
        ]);
        need(response.status() === 200 && !response.request().redirectedFrom());
        await page.waitForURL(SEARCH);
        await page.locator('article h3').first().waitFor({state: 'visible'});
        const articles = page.locator('article');
        need(await articles.count() === 2);
        const rows = [];
        for (const article of await articles.all()) {
            const title = article.locator('h3');
            const link = title.locator('a[href]');
            need(await title.count() === 1 && await link.count() === 1 && await title.isVisible() && await link.isVisible());
            rows.push([(await title.innerText()).trim(), await link.getAttribute('href')]);
        }
        stage = 'csv-get-refusal';
        const csv = await page.goto(CSV, {waitUntil: 'domcontentloaded'});
        need(csv?.url() === CSV && !csv.request().redirectedFrom() && DENIED.includes(csv.status()) &&
            !/csv/i.test(csv.headers()['content-type'] ?? '') && !(csv.headers()['content-disposition']) &&
            await page.locator('article h3').count() === 0);
        stage = 'csv-post-refusal';
        const postCSV = await page.evaluate(async url => {
            const response = await fetch(url, { method: 'POST', redirect: 'error', credentials: 'same-origin',
                body: new URLSearchParams({q: 'otter', format: 'csv'}) });
            if (/csv/i.test(response.headers.get('content-type') ?? '') || response.headers.has('content-disposition')) return 0;
            return response.status;
        }, SEARCH);
        need(DENIED.includes(postCSV));
        stage = 'edge-session-readback';
        need((await page.goto(HOME))?.status() === 200 && page.url() === HOME && await page.locator('input[name="q"]').count() > 0);
        stage = 'issuer-sso';
        owner.readback();
        const token = page.waitForResponse(r => r.url() === AUTH + OIDC + 'token' && r.request().method() === 'POST');
        const [reply] = await Promise.all([token, page.goto(ACCOUNT, {waitUntil: 'domcontentloaded'})]);
        await page.waitForURL(url => cleanURL(url.href) === ACCOUNT, {waitUntil: 'domcontentloaded'});
        need(reply.status() === 200 && !reply.request().redirectedFrom());
        const data = await reply.json();
        need(data.token_type?.toLowerCase() === 'bearer' && typeof data.access_token === 'string');
        return { rows, csvGetStatus: csv.status(), csvPostStatus: postCSV, bearer: data.access_token };
    });
    stage = 'anonymous-search';
    await fresh(browser, ORIGINS, AUTH, gate(ANON, 'anonymous').policy, async page => {
        await loginPage(page, ANON);
        need(await page.locator('article h3').count() === 0);
    });
    return observation;
}

async function main() {
    const [modulePath, binary, mode] = process.argv.slice(2);
    const emit = packet => process.stdout.write(JSON.stringify(packet) + '\n');
    const input = require('node:readline').createInterface({input: process.stdin})[Symbol.asyncIterator]();
    const receive = async () => JSON.parse((await input.next()).value);
    try {
        const browser = await launch(modulePath, binary, ORIGINS);
        let result;
        try {
            if (mode === 'untrusted') {
                stage = 'untrusted';
                const rejected = [];
                for (const origin of ORIGINS) {
                    const url = origin + '/';
                    await fresh(browser, ORIGINS, AUTH, (u, m) => u.href === url && m === 'GET', async page => {
                        try { await page.goto(url); }
                        catch (error) {
                            need(String(error.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));
                            rejected.push(origin);
                        }
                    });
                }
                need(rejected.length === ORIGINS.length);
                result = { untrusted: rejected };
            } else {
                need(mode === 'journey');
                result = await run(browser, receive, emit);
            }
        } finally { await browser.close(); }
        process.stdout.write(JSON.stringify(result) + '\n', () => process.exit(0));
    } catch (_) {
        process.stdout.write(JSON.stringify({ failureStage: stage }) + '\n', () => process.exit(1));
    }
}
if (require.main === module) void main();
module.exports = { authorization, authn, validCallback, gate, accountSSO };

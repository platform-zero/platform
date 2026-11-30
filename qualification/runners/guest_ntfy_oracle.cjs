'use strict';
// Private phase state, never a public result. No URL, actor name, TTL or topic
// is selectable by the caller. The event is a *server* record, not just a nonce.
const {createHash} = require('node:crypto');
const APP = 'https://ntfy.p0.home.arpa';
const TOPIC = 'webservices-alerts';
const TTL = 7 * 24 * 3600; // Commission cache-duration: 168h. Wall clock, not guest uptime.
const CASE = 'ntfy--workflow--web--browser';
const HASH = /^[a-f0-9]{64}$/;
const MARK = /^Private handover notice \[ntfy-[a-f0-9]{32}\]$/;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
function need(ok, label) { if (!ok) throw Error(label); }
function keys(obj, names) {
    return obj !== null && typeof obj === 'object' && !Array.isArray(obj) &&
        Object.keys(obj).length === names.length && names.every(k => Object.hasOwn(obj, k));
}
function bound(b) {
    need(keys(b, ['siteId','installIntentSha256','rosterSha256','stockShellSha256','stockScript','stockSha256']) &&
        typeof b.siteId === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(b.siteId) &&
        [b.installIntentSha256,b.rosterSha256,b.stockShellSha256,b.stockSha256].every(h => typeof h === 'string' && HASH.test(h)) &&
        typeof b.stockScript === 'string' && b.stockScript.length <= 180 &&
        /^\/(?:static|assets)\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_.-]+\.js$/.test(b.stockScript), 'source-binding');
    return b;
}
function event(e, now) {
    need(e && e.event === 'message' && e.topic === TOPIC && typeof e.id === 'string' &&
        /^[a-zA-Z0-9]{12}$/.test(e.id) && typeof e.message === 'string' && MARK.test(e.message) &&
        Number.isSafeInteger(now) && Number.isSafeInteger(e.time) && Number.isSafeInteger(e.expires) &&
        e.time > 0 && e.time <= now + 60 && e.expires - e.time === TTL && e.expires > now &&
        !e.attachment && !e.actions?.length && !e.icon && !e.click, 'retained-event');
    // Fixed key order also defines the wire encoding for the private source oracle.
    return {event:'message', topic:TOPIC, id:e.id, time:e.time, expires:e.expires, message:e.message};
}
function oracle(b, e, now) {
    bound(b);
    return {schemaVersion:1, case:CASE, siteId:b.siteId, installIntentSha256:b.installIntentSha256,
        rosterSha256:b.rosterSha256, stockShellSha256:b.stockShellSha256, stockScript:b.stockScript, stockSha256:b.stockSha256, original:event(e, now)};
}
// A receipt-linked original INSTALL pin, not a digest supplied by the same
// readback that is being tested. A later boot has no write capability.
function source(b, held, receiptPin, now) {
    const expected = oracle(b, held?.original, now);
    need(typeof receiptPin === 'string' && HASH.test(receiptPin) &&
        JSON.stringify(held) === JSON.stringify(expected) && sha(JSON.stringify(expected)) === receiptPin, 'original-oracle');
    return expected;
}
function pollReadback(text, expected, now) {
    need(typeof text === 'string' && Buffer.byteLength(text) <= 1 << 20, 'readback-limit');
    let matches = 0;
    for (const line of text.trimEnd().split('\n')) {
        let item;
        try { item = JSON.parse(line); } catch { throw Error('ntfy-record'); }
        need(item && typeof item === 'object', 'ntfy-record');
        if (item.id !== expected.id && item.message !== expected.message) continue;
        need(JSON.stringify(event(item, now)) === JSON.stringify(expected), 'changed-event');
        matches++;
    }
    need(matches === 1, 'original-event-count');
}
function refusal(role, status, text) {
    // A stale credential, GROUP redirect or blocked network request is not an
    // authenticated ACL refusal. Only the anonymous route may stop at the edge.
    need((role === 'nonsubscriber' && status === 403 || role === 'anonymous' && [401,403].includes(status)) &&
        typeof text === 'string' && Buffer.byteLength(text) <= 512, 'denial-status');
    if (role === 'anonymous' && text.trim() === '') return;
    // Permit only the stock literal error envelope, no extra fields, escaped
    // values, duplicate keys, HTML, private event or extra record next to it.
    const allowed = [ `"code":${status}01`, `"http":${status}`, `"error":"${status === 401 ? 'unauthorized' : 'forbidden'}"` ];
    const parts = /^\s*\{([^{}]*)\}\s*$/.exec(text)?.[1].split(',').map(s => s.trim().replace(/\s*:\s*/, ':'));
    need(parts?.length === 3 && allowed.every(s => parts.includes(s)), 'denial-body');
}
module.exports = {APP,TOPIC,TTL,CASE,HASH,MARK,sha,need,keys,bound,event,oracle,source,pollReadback,refusal};

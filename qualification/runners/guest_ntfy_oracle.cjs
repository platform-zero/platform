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
const PAGE_SHA='f0c8d0384404eb0782501c5035f1821def37383fa71e53f66b3ffd010a4cbaf1';
const SCRIPT_SHA='8cb36174af0c77d4813a14d7a1c9749fd5b5b4e55671161ae0e67ca4e81d8683';
function bound(b) {
    const pins=['installIntentSha256','rosterSha256','readerRouteSha256','nativeCaSha256',
        'nativeLeafSha256','subscriberTokenSha256','nonsubscriberTokenSha256'];
    need(keys(b,['siteId',...pins]) && typeof b.siteId==='string' &&
        /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(b.siteId) &&
        pins.every(k=>typeof b[k]==='string' && HASH.test(b[k])) &&
        b.subscriberTokenSha256!==b.nonsubscriberTokenSha256,'source-binding');
    return {siteId:b.siteId,...Object.fromEntries(pins.map(k=>[k,b[k]]))};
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
    return {schemaVersion:2, case:CASE, readerPageSha256:PAGE_SHA, readerScriptSha256:SCRIPT_SHA,
        ...bound(b), original:event(e, now)};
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
    // This fresh topic has exactly one publication. The native poll sends
    // cached records only, so unrelated records cannot be ignored here.
    const lines = (text.endsWith('\n') ? text.slice(0,-1) : text).split('\n');
    need(lines.length === 1 && lines[0].trim() !== '', 'original-event-count');
    let item;
    try { item = JSON.parse(lines[0]); } catch { throw Error('ntfy-record'); }
    need(JSON.stringify(event(item, now)) === JSON.stringify(expected), 'changed-event');
}
function refusal(role, status, text) {
    // A stale credential, GROUP redirect or blocked network request is not an
    // authenticated ACL refusal. Only the anonymous route may stop at the edge.
    if (role==='anonymous') { need(status===401 && text==='','anonymous-edge-refusal'); return; }
    need(role==='nonsubscriber' && status===403 && typeof text==='string' && Buffer.byteLength(text)<=512,'denial-status');
    // Permit only the stock literal error envelope, no extra fields, escaped
    // values, duplicate keys, HTML, private event or extra record next to it.
    const allowed = [ `"code":${status}01`, `"http":${status}`, `"error":"${status === 401 ? 'unauthorized' : 'forbidden'}"` ];
    const parts = /^\s*\{([^{}]*)\}\s*$/.exec(text)?.[1].split(',').map(s => s.trim().replace(/\s*:\s*/, ':'));
    need(parts?.length === 3 && allowed.every(s => parts.includes(s)), 'denial-body');
}
module.exports = {APP,TOPIC,TTL,CASE,HASH,MARK,PAGE_SHA,SCRIPT_SHA,sha,need,keys,bound,event,oracle,source,pollReadback,refusal};

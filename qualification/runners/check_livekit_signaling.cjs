'use strict';
// Transport-only control. Capture the existing handler without launching Chromium,
// connecting a socket, or treating a permitted handshake as a call.
const assert = require('node:assert/strict');
const {fresh} = require('./guest_multi_origin.cjs');

async function main() {
    const requireRTC = process.argv[2] === '--require-rtc';
    assert.ok(process.argv.length === 2 || (requireRTC && process.argv.length === 3));
    let handler;
    const captured = new Error('stop before newPage');
    const ctx = {
        setDefaultTimeout() {}, setDefaultNavigationTimeout() {}, cookies: async () => [],
        routeWebSocket(pattern, fn) {
            assert.equal(pattern, '**/*');
            handler = fn;
            throw captured;
        },
        async close() {},
    };
    const chat = 'https://chat.p0.home.arpa', rtc = 'https://matrix-rtc.p0.home.arpa';
    await assert.rejects(fresh({newContext: async () => ctx}, [chat, rtc],
        'https://auth.p0.home.arpa', () => false, () => assert.fail('unexpected action')),
        err => err === captured);
    async function disposition(url) {
        const calls = [];
        await handler({url: () => url, close: () => calls.push('closed'),
            connectToServer: () => calls.push('connected')});
        assert.equal(calls.length, 1);
        return calls[0];
    }
    assert.equal(await disposition('wss://unselected.invalid/livekit/sfu/rtc'), 'closed');
    assert.equal(await disposition('wss://matrix-rtc.p0.home.arpa/livekit/sfu/rtc'),
        requireRTC ? 'connected' : 'closed', 'shared HTTPS boundary closes the selected SFU signaling socket');
}

main().catch(e => { console.error(e.message); process.exitCode = 1; });

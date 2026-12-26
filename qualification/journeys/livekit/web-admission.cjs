'use strict';
const supervision=require('../../journey_core/progress.cjs');

// A call-setup diagnostic, not a media test. Do not log URLs with queries, tokens or SDP.
const assert = require('node:assert/strict');
const {chromium} = require('playwright-core');
const {hs, login, create, invite, accept, denied, fresh} = require('../element/client.cjs');
const {host,origin,resolverRules}=require('../../journey_core/browser.cjs');
const focus = origin('matrix-rtc');

function match(response, origin, path) {
  const url = new URL(response.url());
  return response.request().method() === 'POST' && url.origin === origin && url.pathname === path;
}

async function main() {
  const port = Number(process.env.PW_WEB_PORT);
  assert(Number.isInteger(port) && port > 0 && port < 65536);
  const hosts = ['chat', 'matrix', 'matrix-rtc', 'matrix-auth', 'keycloak-auth', 'auth'];
  const rules = resolverRules(hosts.map(host),port);
  const browser = await chromium.launch({timeout:supervision.limit(30000),executablePath: '/usr/bin/chromium', chromiumSandbox: true,
    args: ['--no-proxy-server', '--disable-quic', '--use-fake-device-for-media-stream',
      '--use-fake-ui-for-media-stream', '--host-resolver-rules=' + rules.join(',')]});
  try {
    const alice = await login(browser, 'member-a'), bob = await login(browser, 'member-b');
    const visitor = await login(browser, 'nonmember');
    const name = fresh('Private call'), room = await create(alice, name);
    await invite(alice, room, 'member-b');
    await accept(bob, name, room);
    // Check the Matrix room boundary separately. This is not an SFU refusal.
    const roomDenial = await denied(visitor, room, []);
    // Observe OpenID only as a status code. The widget may request it more than once.
    const openId = [];
    alice.on('response', response => {
      if (match(response, 'https://' + hs, '/_matrix/client/v3/user/' + encodeURIComponent('@chatalice:' + hs) + '/openid/request_token'))
        openId.push(response.status());
    });
    await alice.getByRole('button', {name: 'Video call', exact: true}).click();
    await alice.getByText('Element Call', {exact: true}).last().click();
    const widget = alice.frameLocator(`iframe[src*="/widgets/element-call/"]`);
    const [admission] = await Promise.all([
      alice.waitForResponse(response => match(response, focus, '/livekit/jwt/sfu/get'), {timeout:supervision.limit(60000)}),
      widget.getByRole('button', {name: 'Join call', exact: true}).click(),
    ]);
    const status = admission.status();
    const report = {diagnostic: 'element-call-web-admission', roomDenial, openId, admission: status};
    if (status !== 200) {
      const body = await admission.json().catch(() => null);
      if (/^M_[A-Z_]{1,48}$/.test(body?.errcode)) report.errcode = body.errcode;
      console.log(JSON.stringify(report));
      throw Error('admission refused');
    }
    assert(openId.includes(200));
    console.log(JSON.stringify({...report, media: 'not tested'}));
  } finally { await browser.close(); }
}
main().catch(e => { console.error('Call setup did not complete:', e.name); process.exitCode = 1; });

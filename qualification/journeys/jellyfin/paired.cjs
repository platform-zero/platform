'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {createInterface} = require('node:readline');
const {launch, origin, setup} = require('./site.cjs');
const {login, clip, sample, deny} = require('./player.cjs');

async function run() {
  const browser = await launch(origin);
  let input;
  try {
    const {member, outsider} = await setup(browser);
    // Original account password, never a session or access token. No browser playback before the phone.
    fs.writeFileSync(process.env.PW_SITE + '/mobile-member', JSON.stringify(member), {flag:'wx', mode:0o600});
    input = createInterface({input:process.stdin});
    const lines = input[Symbol.asyncIterator]();
    console.log('READY library');
    const mark = /^stopped:(\d{1,3})$/.exec((await lines.next()).value);
    assert(mark, 'missing phone stop readback');
    const stop = Number(mark[1]);
    assert(stop >= 135 && stop < 200);
    const page = await login(browser, member);
    const direct = process.env.PW_JELLYFIN_MODE === 'direct';
    let item;
    if (direct) page.on('response', r => {
      const m = new URL(r.url()).pathname.match(/\/Items\/([a-f0-9-]{32,36})\/PlaybackInfo/i);
      if (m && r.ok()) item = m[1];
    });
    const v = await clip(page);
    const first = await sample(v);
    await page.waitForTimeout(1800);
    const next = await sample(v);
    assert(Math.abs(first.t - stop) < 9, 'not resumed at the phone stop time');
    assert(next.rgb[2] > 190 && next.rgb[0] < 55 && next.t > first.t + 1 && next.frames > first.frames);
    let boundary = {};
    if (direct) {
      assert(item, 'no resumed item ID');
      await page.context().close();
      boundary = {mode:'direct', item, webVisitorStatus:await deny(browser,outsider,item)};
    }
    console.log(JSON.stringify({journey:'jellyfin-stock-phone-to-web', stop, resume:first.t, rgb:next.rgb, ...boundary}));
  } finally {
    if(input) { input.close(); process.stdin.destroy(); }
    await browser.close();
  }
}
run().catch(e=>{console.error('Paired resume failed:', e.name, String(e.stack).match(/(?:player|site|paired)\.cjs:\d+/)?.[0] || ''); process.exitCode=1;});

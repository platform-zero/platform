'use strict';
// Commission the same disposable fixture, then read *each caller's own* metadata.
// No media URL, playback request, other user's item ID or session is used here.
const assert = require('node:assert/strict');
const {launch, origin, page, client, setup} = require('./site.cjs');

function items(response) {
  assert(Array.isArray(response.Items));
  assert.equal(response.Items.length, response.TotalRecordCount, 'partial catalog response');
  return response.Items;
}

async function inspect(browser, account, expectClip) {
  const p = await page(browser);
  try {
    const api = client(p);
    const loginId = await api('POST', '/Users/AuthenticateByName', account);
    const self = await api('GET', '/Users/Me');
    assert.equal(typeof loginId, 'string');
    assert(loginId.length > 0);
    assert.equal(self.Id, loginId);
    assert.equal(self.Name, account.Username);
    const policy = self.Policy;
    assert.equal(policy.IsAdministrator, false);
    assert.equal(policy.EnableAllFolders, false);
    assert(Array.isArray(policy.EnabledFolders));
    const views = items(await api('GET', '/UserViews'));
    const fixtureViews = views.filter(v => v.Name === 'Screening');
    // Mirror the home screen's Recently Added read. Do not pass a library or item ID
    // obtained from a different account; the visitor starts from its own home.
    let latest;
    for (let attempt = 0; attempt < 45; attempt++) {
      latest = await api('GET', '/Items/Latest?Limit=16');
      assert(Array.isArray(latest));
      if (!expectClip || latest.some(v => v.Name === 'Field Clock')) break;
      await p.waitForTimeout(1000);
    }
    const clips = latest.filter(v => v.Name === 'Field Clock');
    const result = {
      actor: self.Name, administrator: policy.IsAdministrator, allFolders: policy.EnableAllFolders,
      grantedFolders: policy.EnabledFolders.length, playbackEnabled: policy.EnableMediaPlayback,
      downloadingEnabled: policy.EnableContentDownloading,
      libraries: views.length, screeningVisible: fixtureViews.length === 1,
      recentlyAdded: latest.length, clipVisible: clips.length > 0, clipType: clips[0]?.Type ?? null
    };
    // Report divergence as a finding; don't silently interpret an unexpected catalog as isolation.
    console.log(JSON.stringify(result));
    return {id: self.Id, result, scopeMatches: expectClip ? fixtureViews.length === 1 &&
      policy.EnabledFolders.includes(fixtureViews[0].Id) : fixtureViews.length === 0};
  } finally {
    await p.context().close();
  }
}

async function run() {
  const browser = await launch(origin);
  try {
    const people = await setup(browser);
    const p = await page(browser);
    const info = await client(p)('GET', '/System/Info/Public');
    assert.equal(info.StartupWizardCompleted, true);
    console.log(JSON.stringify({diagnostic: 'jellyfin-own-catalog', serverVersion: info.Version}));
    await p.context().close();
    const member = await inspect(browser, people.member, true);
    const visitor = await inspect(browser, people.outsider, false);
    assert.notEqual(member.id, visitor.id);
    for (const [actor, expected] of [[member, true], [visitor, false]]) {
      assert(actor.scopeMatches);
      assert.equal(actor.result.playbackEnabled, true, 'a global playback ban would mask library scope');
      assert.equal(actor.result.downloadingEnabled, true, 'download policy differs from original fixture');
      assert.equal(actor.result.grantedFolders, expected ? 1 : 0);
      assert.equal(actor.result.libraries, expected ? 1 : 0);
      assert.equal(actor.result.recentlyAdded, expected ? 1 : 0);
      assert.equal(actor.result.screeningVisible, expected);
      assert.equal(actor.result.clipVisible, expected);
    }
    console.log('Distinct principals verified; diagnostic only. Media delivery was not tested.');
  } finally {
    await browser.close();
  }
}
run().catch(e => { console.error('Catalog inspection failed:', e.name,
  String(e.stack).match(/(?:inspect-catalog|site)\.cjs:\d+/)?.[0] || ''); process.exitCode = 1; });

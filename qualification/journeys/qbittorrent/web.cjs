'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Browser actions on a page already admitted by the real Keycloak gateway.
// Seed creation, guest-volume digest and gateway enrollment are separate from these actions.
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {isIPv4} = require('node:net');
const origin = require('../../journey_core/routes.cjs').origin('qbittorrent');
const name = 'p0v3-original-private.bin';
const hash = (algo, b) => createHash(algo).update(b).digest('hex');

function checkFixture({torrent, infoHash, peer}) {
  // Accept ONLY the existing single-piece, trackerless private fixture format.
  const prefix = Buffer.from('d4:infod6:lengthi131072e4:name25:p0v3-original-private.bin12:piece lengthi262144e6:pieces20:');
  const suffix = Buffer.from('7:privatei1eee');
  assert(Buffer.isBuffer(torrent) && torrent.length === prefix.length + 20 + suffix.length);
  assert(torrent.subarray(0,prefix.length).equals(prefix) && torrent.subarray(-suffix.length).equals(suffix));
  assert.equal(hash('sha1', torrent.subarray(7,-1)), infoHash);
  const [ip,port,...rest] = peer.split(':');
  assert(!rest.length && port === '6881' && isIPv4(ip) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
}

async function transfer(page, fixture, native, mark=()=>{}) {
  mark('qBittorrent login');
  checkFixture(fixture);
  assert.equal(new URL(page.url()).origin, origin);
  await page.locator('#username').fill(native.user);
  await page.locator('#password').fill(native.password);
  await page.locator('#loginButton').click();
  const picker = page.locator('#fileselectButton');
  await picker.waitFor({state:'attached'});
  const table = page.locator('#torrentsTableDiv');
  await table.waitFor();
  assert.equal(await table.locator('tbody tr').count(), 0);
  mark('choose private torrent');
  await picker.setInputFiles({name:'fixture.torrent', mimeType:'application/x-bittorrent', buffer:fixture.torrent});
  const dialog = page.frameLocator('iframe[src*="addtorrent.html"]');
  await dialog.getByRole('button',{name:'Download',exact:true}).click();
  mark('find exact torrent row');
  const row = table.locator(`tr[data-row-id="${fixture.infoHash}"]`);
  await row.getByText(name,{exact:true}).waitFor();
  await row.click();
  mark('open peer list');
  await page.locator('#propPeersLink').click();
  await page.locator('#torrentPeersTableDiv').click({button:'right'});
  await page.locator('#torrentPeersMenu a[href="#addPeer"]').click();
  const peers = page.frameLocator('iframe[src*="addpeers.html"]');
  mark('add isolated seeder');
  await peers.locator('#peers').fill(fixture.peer);
  await peers.locator('#addPeersOk').click();
  // Wait for the selected row's displayed completion, not an API-only percentage.
  mark('wait for visible completion');
  await row.getByText(/^100(?:\.0+)?%$/).first().waitFor({timeout:supervision.limit(120000)});
}

async function gatewayOnly(page, infoHash) {
  // The caller must independently complete the site's gateway login in this context,
  // with no native sign-in. A redirect to Keycloak is not an authorization result.
  assert.match(infoHash,/^[a-f0-9]{40}$/);
  assert.equal(new URL(page.url()).origin, origin);
  await page.locator('#loginButton').waitFor();
  assert(!(await page.context().cookies(origin)).some(c=>/^QBT_SID/.test(c.name)));
  const status = await page.evaluate(async h => {
    const r = await fetch('/api/v2/torrents/info?hashes='+h, {cache:'no-store',redirect:'error'});
    return r.status;
  },infoHash);
  assert.equal(status,403);
  return status;
}
module.exports = {checkFixture, transfer, gatewayOnly};

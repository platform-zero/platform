'use strict';
// Stock app portion of a v2 guest_multi_origin.fresh context, not a browser
// launcher or a login-cookie handoff. Compose with the pinned issuer/edge gate.
const {need, one} = require('./guest_multi_origin.cjs');
const {authorization} = require('./guest_searxng.cjs');
const APP = 'https://qbittorrent.p0.home.arpa', ROOT = APP+'/', SESSION = 'https://keycloak-auth.p0.home.arpa/oauth2/auth';
const LOGIN = '/api/v2/auth/login', NAME = 'p0v3-original-private.bin';
const info = o => '/api/v2/torrents/info?hashes='+o.infoHash;
function original(o) {
  need(o && /^[a-f0-9]{40}$/.test(o.infoHash) && o.originalTorrentName === NAME && o.length === 131072 &&
    Number.isSafeInteger(o.addedOn) && o.addedOn > 0 && /^[a-f0-9]{64}$/.test(o.downloadSha256) && /^[a-f0-9]{64}$/.test(o.torrentSha256));
}
function appBoundary(o, issuerPolicy) {
  original(o);
  let local = false, spent = false, refused = false, permit;
  return {
    // Irreversible in this fresh context: no issuer or gateway hop while the
    // service password is in the app document, even a redirect from that app.
    localOnly() { need(!local); local = true; },
    arm(login, password) { need(local && !spent && !permit && login && password); permit = {login,password}; },
    used: () => spent,
    // No magnet, upload, tracker, addPeers, preferences write, local file or
    // arbitrary same-host GET. An unknown stock resource fails closed.
    policy(u, method, type, main, body) {
      if (refused || u.username || u.password || u.hash) return false;
      if (u.origin !== APP) return !local && ['https://auth.p0.home.arpa','https://keycloak-auth.p0.home.arpa'].includes(u.origin) &&
        typeof issuerPolicy === 'function' && issuerPolicy(u,method,type,main,body);
      if (!main) return false;
      const xhr = ['Fetch','XHR'].includes(type), p = u.pathname;
      if (method === 'POST' && xhr && u.href === APP+LOGIN && permit && !spent) {
        const allowed = permit; permit = null; spent = true;
        const q = new URLSearchParams(body);
        refused = [...q].length !== 2 || !one(q,'username',allowed.login) || !one(q,'password',allowed.password);
        return !refused;
      }
      if (method !== 'GET') return false;
      if (type === 'Document') return u.href === ROOT;
      if (local && xhr && u.href === APP+info(o)) return true;
      if (xhr && spent) {
        if (p === '/api/v2/sync/maindata') return !u.search || ([...u.searchParams].length === 1 && /^\d{1,10}$/.test(u.searchParams.get('rid') ?? ''));
        if (['/api/v2/app/preferences','/api/v2/app/version','/api/v2/app/buildInfo'].includes(p)) return !u.search;
        if (p === '/api/v2/torrents/properties') return u.search === '?hash='+o.infoHash;
      }
      return ['Stylesheet','Script','Image','Font','XHR','Fetch'].includes(type) &&
        /^(?:\/(?:scripts|css|icons|images|fonts|views)\/[a-z0-9_./-]+\.(?:js|css|svg|png|woff2?|html)|\/favicon\.ico)$/i.test(p) &&
        (!u.search || /^\?v=[a-z0-9.-]{1,40}$/i.test(u.search));
    }
  };
}
async function gateway(page, owner) {
  const r = await page.goto(SESSION, {waitUntil:'commit'});
  need(r && r.url() === SESSION && r.request().method() === 'GET' && r.request().isNavigationRequest() &&
    r.frame() === page.mainFrame() && !r.request().redirectedFrom() && !r.fromServiceWorker());
  const subjects = await r.headerValues('x-auth-request-user'), names = await r.headerValues('x-auth-request-preferred-username');
  if (!owner) { need(r.status() === 401 && !subjects.length && !names.length); return r.status(); }
  need(r.status() === 202 && /^[a-z][a-z0-9-]{0,31}$/.test(owner.login) && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(owner.subject) &&
    subjects.length === 1 && subjects[0] === owner.subject && names.length === 1 && names[0] === owner.login);
  return subjects[0];
}
async function anonymous(page,o) {
  original(o); const status = await gateway(page,null);
  const r = await page.goto(ROOT, {waitUntil:'domcontentloaded'});
  need(r && r.status() === 200 && authorization(new URL(r.url()),'p0v3-edge','https://keycloak-auth.p0.home.arpa/oauth2/callback',ROOT));
  const first = r.request().redirectedFrom(), redirect = await first?.response();
  need(r.frame() === page.mainFrame() && !r.fromServiceWorker() && first && first.frame() === page.mainFrame() &&
    first.isNavigationRequest() && first.method() === 'GET' && first.url() === ROOT && !first.redirectedFrom() &&
    [302,303,307].includes(redirect?.status()) && await redirect.headerValue('location') === r.url());
  await page.locator('#kc-form-login').waitFor({state:'visible'});
  const text = await page.locator('body').innerText();
  need(!text.includes(NAME) && !text.includes(o.infoHash));
  return status;
}
async function read(page,path) {
  return page.evaluate(async ({path,root}) => {
    if (location.href !== root) throw Error('Foreign transfer document');
    const r = await fetch(path,{credentials:'same-origin',redirect:'error',cache:'no-store'});
    const stream = r.body.getReader(), decoder = new TextDecoder('utf-8',{fatal:true});
    let size = 0, body = '';
    for (;;) {
      const {done,value} = await stream.read(); if (done) break;
      size += value.length; if (size > 65536) { await stream.cancel(); throw Error('Unbounded transfer read'); }
      body += decoder.decode(value,{stream:true});
    }
    return {status:r.status,body:body+decoder.decode()};
  },{path,root:ROOT});
}
function matchingHistory(o,r) {
  return r.hash === o.infoHash && r.name === NAME && r.size === o.length && r.added_on === o.addedOn && r.progress === 1 &&
    Number.isSafeInteger(r.downloaded) && Number.isSafeInteger(r.downloaded_session) && Math.max(r.downloaded,r.downloaded_session) >= o.length;
}
// Original issuer owner has already completed the v2 gateway journey in this
// SAME fresh context. readLocal supplies only the commissioned qbt-native slot,
// not the issuer password. journal spends one login intent per browser phase.
async function ownerHistory(page,o,owner,gate,readLocal,journal) {
  original(o); need(owner); const gatewayOwner = await gateway(page,owner); gate.localOnly();
  const entry = await page.goto(ROOT, {waitUntil:'domcontentloaded'});
  need(entry && entry.url() === ROOT && entry.status() === 200 && !entry.request().redirectedFrom());
  await page.locator('input#username').waitFor({state:'visible'});
  await page.locator('input#password').waitFor({state:'visible'});
  const denied = await read(page,info(o)), text = await page.locator('body').innerText();
  need(denied.status === 403 && [denied.body,text].every(s => !s.includes(o.infoHash) && !s.includes(NAME)));
  await journal(); // durable, exclusive, no retry on uncertain submission
  const password = await readLocal(); need(/^[0-9a-f]{64}$/.test(password));
  gate.arm(owner.login,password);
  const [response] = await Promise.all([page.waitForResponse(r => r.url() === APP+LOGIN && r.frame() === page.mainFrame() && r.request().method() === 'POST'),
    page.evaluate(({root,login,password}) => {
      const user = document.querySelector('input#username'), pass = document.querySelector('input#password'), submit = document.querySelector('#login');
      if (location.href !== root || !user || pass?.type !== 'password' || !submit || [user,pass,submit].some(x => x.disabled || !x.getClientRects().length)) throw Error('Local login form changed');
      user.value = login; pass.value = password; submit.click();
    },{root:ROOT,login:owner.login,password})]);
  need(gate.used() && response.status() === 204 && !response.fromServiceWorker());
  const row = page.getByRole('row').filter({has:page.getByText(NAME,{exact:true})});
  await row.getByText(NAME,{exact:true}).click();
  const complete = row.getByText(/^100(?:\.0+)?%$/).and(page.locator(':visible')).first();
  await complete.waitFor({state:'visible'});
  const progress = (await complete.innerText()).trim(); need(/^100(?:\.0+)?%$/.test(progress));
  const result = await read(page,info(o)); need(result.status === 200);
  const rows = JSON.parse(result.body); need(Array.isArray(rows) && rows.length === 1 && matchingHistory(o,rows[0]));
  const fields = ['hash','size','name','added_on','progress','downloaded','downloaded_session'];
  return {row:Object.fromEntries(fields.map(k=>[k,rows[0][k]])),gatewayOwner,denial:denied.status,progress};
}
module.exports = {appBoundary,gateway,anonymous,ownerHistory,matchingHistory};

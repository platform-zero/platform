'use strict';
// Notebook phase body, NOT a launcher. The existing v2 lifecycle must select the
// completed Hub INSTALL on this opted-in site and retain its pin off-target.
// Hub owns native sign-in/issuer custody; we own pristine contexts and switch
// from its login policy to a read-only per-hop policy at the authenticated home.
const {createHash} = require('node:crypto');
const origin = 'https://notebooks.p0.home.arpa';
const hubCase = 'jupyterhub--workflow--web--browser';
const boundary = require('./guest_multi_origin.cjs');
const issuer = 'https://auth.p0.home.arpa';
const origins = [origin, issuer, 'https://keycloak-auth.p0.home.arpa'];
const isPin = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const sha = b => createHash('sha256').update(b).digest('hex');
class Refused extends Error {}
function need(ok, stage) { if (!ok) throw new Refused(`notebook-${stage}`); }
function json(bytes, max) {
  need(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= max, 'record-size');
  try { return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes)); }
  catch { throw Error('notebook-record-format'); }
}
function predecessor(gate, install, bytes) {
  need(gate && Object.keys(gate).sort().join(',') === 'hubInstallSha256,siteOracleSha256' &&
    isPin(gate.siteOracleSha256) && isPin(gate.hubInstallSha256) &&
    Buffer.isBuffer(install) && install.length <= 16384 && sha(install) === gate.hubInstallSha256, 'hub-install-pin');
  const h = json(install, 16384);
  need(Object.keys(h).sort().join(',') === 'assertions,case,invocationId,originalHubNotebookOracleSha256,phase,phaseIntentSha256,schemaVersion,siteOracleSha256,strictUiWitnessSha256' &&
    h.schemaVersion === 1 && h.case === hubCase && h.phase === 'INSTALL' &&
    /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(h.invocationId) &&
    Object.keys(h.assertions).sort().join(',') === 'browser-authorization-denial,browser-workflow' &&
    h.siteOracleSha256 === gate.siteOracleSha256 && h.assertions?.['browser-workflow'] === true &&
    h.assertions?.['browser-authorization-denial'] === true && isPin(h.strictUiWitnessSha256) &&
    isPin(h.phaseIntentSha256) && Buffer.isBuffer(bytes) && bytes.length <= 4096 &&
    sha(bytes) === h.originalHubNotebookOracleSha256, 'hub-original');
  // Reuse the managed Hub browser oracle. No standalone token/endpoint, alternate
  // code, caller-selected filename, synthetic file or recovery creation branch.
  const o = json(bytes, 4096);
  need(Object.keys(o).sort().join(',') === 'cellId,deniedUser,executionCount,notebookName,otherUser,output,owner,rawSha256,sourceCode' &&
    o.owner === 'alice' && o.otherUser === 'bob' && o.deniedUser === 'outsider' &&
    typeof o.notebookName === 'string' && /^p0v3-[a-f0-9]{24}\.ipynb$/.test(o.notebookName) &&
    typeof o.cellId === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(o.cellId) && isPin(o.rawSha256) &&
    Number.isSafeInteger(o.executionCount) && o.executionCount >= 1 &&
    o.sourceCode === 'print(sum(range(11)))' && o.output === '55', 'oracle');
  return Object.freeze(o);
}
const tree = o => '/user/alice/lab/tree/' + o.notebookName;
const rawPath = o => '/user/alice/files/' + o.notebookName;
const text = v => typeof v === 'string' ? v : Array.isArray(v) && v.every(x=>typeof x === 'string') ? v.join('') : null;
function stored(raw, o) {
  const doc = json(raw, 65536);
  const nativeSha256 = sha(raw);
  need(nativeSha256 === o.rawSha256 && doc.nbformat === 4 && Array.isArray(doc.cells) && doc.cells.length === 1, 'saved-file');
  const c = doc.cells[0];
  need(c.cell_type === 'code' && c.id === o.cellId && text(c.source) === o.sourceCode &&
    c.execution_count === o.executionCount && Array.isArray(c.outputs) && c.outputs.length === 1, 'saved-cell');
  const out = c.outputs[0];
  need(out.output_type === 'stream' && out.name === 'stdout' && text(out.text) === o.output + '\n', 'saved-stdout');
  return {nativeSha256, cellId:c.id, executionCount:c.execution_count};
}
// Positive denial is from the active worker or its Hub OAuth client, never a
// generic access gateway/login redirect, quota/spawn error or a stopped server.
function oauth(u) {
  const one = (k,v) => u.searchParams.getAll(k).length === 1 && u.searchParams.get(k) === v;
  return u.pathname === '/hub/api/oauth2/authorize' &&
    [...u.searchParams.keys()].sort().join(',') === 'client_id,redirect_uri,response_type,state' &&
    one('client_id','jupyterhub-user-alice') &&
    one('redirect_uri', origin + '/user/alice/oauth_callback') && one('response_type','code');
}
function policy(o, role) {
  let attemptedWrite = false, state = null, authorized = false;
  function allow(u, method, kind, main) {
    if (method !== 'GET' && method !== 'HEAD') { attemptedWrite = true; return false; }
    if (!main || u.origin !== origin || u.username || u.password || u.hash) return false;
    const path = u.pathname;
    if (kind === 'Document') {
      if (u.search === '' && path === tree(o)) return true;
      const states = u.searchParams.getAll('state');
      if (states.length !== 1 || !/^[A-Za-z0-9._~=-]{1,2048}$/.test(states[0])) return false;
      if (oauth(u) && !authorized && state === null) { state = states[0]; return true; }
      // Only the owner's original client may complete this native handshake;
      // no consent POST or code replay. A denied user must stay on a refusal.
      if (role === o.owner && path === '/user/alice/oauth_callback' && states[0] === state &&
        [...u.searchParams.keys()].sort().join(',') === 'code,state' && u.searchParams.get('code')) {
        state = null; authorized = true; return true;
      }
      return false;
    }
    if (['XHR','Fetch'].includes(kind)) {
      if (path === '/hub/api/user' && !u.search) return true;
      if (role !== 'alice') return false;
      if (path === rawPath(o) && !u.search) return true;
      // Same original, native read models only. No kernels, terminals, content
      // creation, session POST, workspace PUT, /hub/spawn, or arbitrary /files.
      return path === '/user/alice/api/contents/' + o.notebookName ||
        ['/user/alice/api/status','/user/alice/api/sessions','/user/alice/api/kernelspecs',
         '/user/alice/api/contents','/user/alice/api/contents/'].includes(path) ||
        /^\/user\/alice\/lab\/api\/(settings|themes|translations|workspaces)(\/[-a-zA-Z0-9_:@./]+)?$/.test(path);
    }
    return ['Script','Stylesheet','Image','Font'].includes(kind) &&
      /^\/(?:hub\/static|user\/alice\/(?:static|lab\/extensions|lab\/api\/themes))\/[-a-zA-Z0-9_@./]+$/.test(path);
  }
  return {allow, clean:()=>!attemptedWrite};
}
// GET using the page's verified TLS route and cookies, not a host API client.
// Refuse redirects and bound bytes before parsing. Never return private models
// or credentials to the phase recorder.
async function bytesAt(page, path) {
  const bytes = await page.evaluate(async url => {
    const response = await fetch(url, {method:'GET', redirect:'error', mode:'same-origin',
      credentials:'same-origin', cache:'no-store', signal:AbortSignal.timeout(10000)});
    if (response.url !== url || response.status !== 200 || !response.body) throw Error('readback-refused');
    const reader = response.body.getReader(), buf = new Uint8Array(65536);
    let n = 0;
    try {
      for (;;) {
        const {done, value} = await reader.read(); if (done) break;
        if (value.length > buf.length - n) throw Error('readback-size');
        buf.set(value,n); n += value.length;
      }
    } finally { await reader.cancel(); }
    return Array.from(buf.subarray(0,n));
  }, origin + path);
  return Buffer.from(bytes);
}
async function subject(page, role) {
  const user = json(await bytesAt(page, '/hub/api/user'), 65536);
  need(user.name === role && user.admin === false, 'authenticated-subject');
  return user.name;
}
// One active panel + ARIA link to its selected tab. Scope all observations
// to that single visible code cell (never sidebar/body text or another tab).
async function documentView(page, o) {
  const url = origin + tree(o);
  const response = await page.goto(url, {waitUntil:'domcontentloaded', timeout:30000});
  need(response && response.status() === 200 && response.url() === url, 'lab-response');
  const panel = page.locator('#jp-main-dock-panel .jp-NotebookPanel.jp-mod-current:visible');
  await panel.waitFor({state:'visible', timeout:30000});
  await panel.locator('.jp-CodeCell .jp-OutputArea-output pre').waitFor({state:'visible', timeout:15000});
  const view = await panel.evaluate(p => {
    const visible = n => n && n.getClientRects().length && getComputedStyle(n).visibility === 'visible';
    const single = (root, selector) => {
      const ns = root?.querySelectorAll(selector); return ns?.length === 1 && visible(ns[0]) ? ns[0] : null;
    };
    const tab = document.getElementById(p.getAttribute('aria-labelledby'));
    const cell = single(p,'.jp-Notebook .jp-Cell');
    if (!visible(tab) || !tab.matches('.lm-TabBar-tab.lm-mod-current') ||
        !cell?.matches('.jp-CodeCell') || !single(cell,'.jp-OutputArea-output')) return null;
    return {url:location.href, tab:single(tab,'.lm-TabBar-tabLabel')?.innerText, cellId:cell.getAttribute('data-cell-id'),
      source:single(cell,'.jp-InputArea-editor .cm-content')?.innerText,
      count:single(cell,'.jp-InputPrompt')?.innerText.trim(),
      output:single(cell,'.jp-OutputArea-output pre')?.innerText};
  });
  need(view && view.url === url && page.url() === url && view.tab === o.notebookName &&
    (view.cellId === null || view.cellId === o.cellId) && view.source === o.sourceCode && view.count === `[${o.executionCount}]:` &&
    [o.output,o.output+'\n'].includes(view.output), 'active-original-cell');
  const saved = stored(await bytesAt(page, rawPath(o)), o);
  need(page.url() === url, 'changed-document');
  return {tab:view.tab, prompt:view.count, output:view.output, saved};
}
async function denied(page, o, role) {
  const url = origin + tree(o);
  const r = await page.goto(url, {waitUntil:'domcontentloaded', timeout:30000});
  need(r && r.status() === 403 && r.url() === page.url(), 'denial-response');
  const u = new URL(r.url());
  need(u.origin === origin && (u.href === url || oauth(u)), 'denial-target');
  const body = await page.locator('body').innerText({timeout:10000});
  need(body.length <= 32768 && /\b(not allowed|do not have permission)\b/i.test(body) &&
    !body.includes(o.sourceCode) && !/(^|\s)55(\s|$)/.test(body) &&
    await page.locator('.jp-Notebook, input[type=password]').count() === 0, 'native-refusal');
  return {subject:await subject(page, role), path:u.pathname, status:r.status()}; // never store OAuth query
}
async function readPhase({phase, gate, hubInstall, oracleBytes, originalPin, browser, hubActor}) {
  const o = predecessor(gate, hubInstall, oracleBytes);
  // The Hub INSTALL pin commits to this site, Hub UI witness and exact oracle.
  // Reboot/restore must also match Notebook's independently retained INSTALL.
  const source = gate.hubInstallSha256;
  need(phase === 'install' ? originalPin === null :
    ['reboot','restore'].includes(phase) && originalPin === source, 'phase-source');
  const observations = [];
  for (const role of [o.owner, o.otherUser, o.deniedUser]) {
    need(browser.contexts().length === 0, 'dirty-browser');
    const guard = policy(o, role);
    const actor = hubActor(role); // fixed original roster; no context or password supplied by the caller
    let reading = false, seen = false;
    await boundary.fresh(browser, origins, issuer, (...args) =>
      reading ? guard.allow(...args) : actor.policy(...args), async page => {
      await actor.signIn(page);
      reading = true;
      need(page.url() === origin + '/hub/home', 'hub-context');
      await subject(page, role);
      if (role === o.owner) observations.push({document:await documentView(page, o), subject:await subject(page, role)});
      else observations.push(await denied(page, o, role));
      seen = true;
    });
    need(seen && guard.clean() && browser.contexts().length === 0, 'read-only-actor');
  }
  // Separate the held predecessor pin from THIS phase's observed readback and
  // refusals. Neither is a qualification receipt. No private model/URLs in logs.
  return {originalHubInstallSha256:source, notebookUiSha256:sha(JSON.stringify([phase, source, observations]))};
}
async function notebookPhase(args) {
  try { return await readPhase(args); }
  catch (e) { if (e instanceof Refused) throw e; throw Error('notebook-readback-refused'); }
}
module.exports = {notebookPhase};

'use strict';
// MAS-only projection for the existing v2 guest browser boundary. No CLI, credentials,
// token exchange, Element fetch, registration API or authority to issue a receipt.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {parsed, one} = require('./guest_multi_origin.cjs');
const mas = 'https://matrix-auth.p0.home.arpa', issuer = 'https://auth.p0.home.arpa/realms/p0v3';
const provider = '01HFVBY12TMNTYTBV8W921M5FA';
const callback = mas + '/upstream/callback/' + provider;
const homeserver = 'matrix.p0.home.arpa', client = '01J00000000000000000000001';
const members = ['member-a','member-b'], roles = [...members,'nonmember'];
const hex = /^[0-9a-f]{64}$/, uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const need = ok => { if (!ok) throw Error('MAS account binding refused'); };
const digest = x => crypto.createHash('sha256').update(JSON.stringify(x)).digest('hex');
function providerUUID() {
  const n = [...provider].reduce((acc,c) => acc*32n + BigInt('0123456789ABCDEFGHJKMNPQRSTVWXYZ'.indexOf(c)), 0n);
  return n.toString(16).padStart(32,'0').replace(/^(.{8})(.{4})(.{4})(.{4})(.*)$/, '$1-$2-$3-$4-$5');
}
// Owner-held native projection (not browser-supplied). Include unlinked local users;
// an inner join would incorrectly accept a newly created but unlinked nonmember.
const linkedUsersQuery = 'SELECT u.username,l.subject,l.upstream_oauth_provider_id::text,u.user_id::text,u.can_request_admin '+
  'FROM users u LEFT JOIN upstream_oauth_links l ON l.user_id=u.user_id ORDER BY u.username';
function validLogin(s) {
  return typeof s === 'string' && /^[a-z][a-z0-9]{2,23}$/.test(s) &&
    !['admin','administrator','root','guest','system','default','support','rssobserver','true','false','null','yes','off','p0verify'].includes(s);
}
function originalPin(site, actors, rows) {
  need(uuid.test(site.id) && hex.test(site.policySha256) && hex.test(site.releaseSha256));
  need(Object.keys(actors).sort().join('/') === [...roles].sort().join('/') && Array.isArray(rows) && rows.length === 2);
  const seen = new Set(), ids = new Set(), custody = new Set(), recovery = new Set(), native = new Set();
  const records = roles.map(role => {
    const a = actors[role];
    need(validLogin(a.login) && uuid.test(a.sub) && hex.test(a.firstUsePin) &&
      !seen.has(a.login) && !ids.has(a.sub) && !custody.has(a.firstUsePin));
    seen.add(a.login); ids.add(a.sub); custody.add(a.firstUsePin);
    const matches = rows.filter(r => r.login === a.login);
    if (role === 'nonmember') {
      need(!matches.length && !('device' in a) && !('keyPin' in a));
      return [role, a.login, a.sub, a.firstUsePin];
    }
    need(matches.length === 1);
    const r = matches[0];
    need(uuid.test(r.masId) && !native.has(r.masId) && r.provider === providerUUID() && r.sub === a.sub && r.admin === false);
    need(typeof a.device === 'string' && /^[A-Za-z0-9_-]{1,80}$/.test(a.device) && a.client === client && hex.test(a.keyPin) && !recovery.has(a.keyPin));
    native.add(r.masId); recovery.add(a.keyPin);
    return [role, a.login, a.sub, r.provider, r.masId, a.firstUsePin, a.client, a.device, a.keyPin];
  });
  return digest(['mas-chat-original-v1', site.id, site.policySha256, site.releaseSha256, issuer, homeserver, ...records]);
}
// Called once per actor BEFORE first-use/login may link upstream identity. Original
// immutable directory comes from the v2 gate, outside both site and result paths.
function reserveEnrollment(dir, phase, role, policyPin) {
  need(phase === 'install' && roles.includes(role) && hex.test(policyPin) && path.isAbsolute(dir) && fs.realpathSync(dir) === dir);
  const f = fs.constants, root = fs.lstatSync(dir);
  function claim(name) {
    const d = fs.openSync(dir, f.O_RDONLY | f.O_DIRECTORY | f.O_NOFOLLOW);
    try {
      const st = fs.fstatSync(d); need(st.dev === root.dev && st.ino === root.ino && st.uid === process.getuid() && (st.mode & 0o7777) === 0o700);
      const fd = fs.openSync(`/proc/self/fd/${d}/${name}.intent`, f.O_WRONLY | f.O_CREAT | f.O_EXCL | f.O_NOFOLLOW, 0o600);
      try { fs.writeFileSync(fd, ['mas-first-use-v1', policyPin, name, ''].join('\n')); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      fs.fsyncSync(d);
    } finally { fs.closeSync(d); }
  }
  claim(`mas-${role}`);
  return action => {
    need(['update-password','configure-totp','redeem-mail'].includes(action));
    claim(`mas-${role}-${action}`);
  };
}
function upstreamState(raw) {
  const u = parsed(raw), q = u.searchParams;
  need(u.origin+u.pathname === issuer+'/protocol/openid-connect/auth' && one(q,'client_id','matrix-mas') &&
    one(q,'response_type','code') && one(q,'redirect_uri',callback) && one(q,'code_challenge_method','S256') &&
    q.getAll('code_challenge').length === 1 && /^[\w-]{43}$/.test(q.get('code_challenge')) &&
    q.getAll('state').length === 1 && /^[\w.~%-]{8,1024}$/.test(q.get('state')));
  return q.get('state');
}
function returned(raw, state) {
  const u = parsed(raw), q = u.searchParams;
  need(u.origin+u.pathname === callback && state && one(q,'state',state) && !q.has('error') &&
    q.getAll('code').length === 1 && /^[\w.~-]{1,2048}$/.test(q.get('code')) && (!q.has('iss') || one(q,'iss',issuer)));
}
// Arm before the last native issuer form in the nonmember's OWN previously verified
// browser context. A KC OTP prompt, anonymous redirect or text on chat is not a denial.
async function observeReturn(page, state, completeIssuer, expectedLink = null) {
  const [req] = await Promise.all([page.waitForRequest(req => req.isNavigationRequest() && req.method() === 'GET' &&
    req.frame() === page.mainFrame() && req.url().split('?')[0] === callback), completeIssuer()]);
  returned(req.url(), state);
  const prev = req.redirectedFrom();
  need(prev && prev.frame() === page.mainFrame() && prev.isNavigationRequest());
  const u = parsed(prev.url()); need((u.origin+u.pathname).startsWith(issuer+'/'));
  if (expectedLink !== null) {
    // Until the stock continuation is separately reviewed, accept only a
    // direct main-frame GET from the one link released by original custody.
    need(u.href===expectedLink && u.origin+u.pathname===issuer+'/login-actions/action-token' &&
      one(u.searchParams,'client_id','matrix-mas') && prev.method()==='GET' && !prev.redirectedFrom());
  }
  const response = await prev.response(); need(response && [302,303].includes(response.status()));
  const loc = await response.headerValue('location'); need(loc && new URL(loc,prev.url()).href === req.url());
}
async function denialPage(page) {
  const msg = page.getByText(/not allowed to register|registration (?:is )?(?:not allowed|disabled)/i);
  await msg.waitFor({state:'visible'});
  need(parsed(page.url()).origin === mas);
}
// Read-only projection after normal human enrollment, in the same subject-bound
// context. Only follow an actual account UI session link, never guess a grant or call GraphQL.
async function accountRecord(page, actor) {
  // Page is supplied by the v2 context after committed account navigation. In
  // particular, do not start login or silently obtain a replacement grant here.
  need(accountURL(page.url()));
  await page.getByText('@'+actor.login+':'+homeserver,{exact:true}).waitFor({state:'visible'});
  const sessions = page.getByRole('link',{name:/^(Sessions|Manage sessions)$/i});
  const to = new URL(await sessions.getAttribute('href'),page.url());
  need(accountURL(to.href) && /\/sessions\/?$/.test(to.href));
  await sessions.click(); need(page.url() === to.href);
  // Require the original Element device from independent chat custody on the same
  // visible link whose URL identifies the durable MAS session. Never select the newest row.
  const row = page.getByRole('link').filter({has:page.getByText(actor.device,{exact:true})});
  await row.waitFor({state:'visible'});
  const detail = new URL(await row.getAttribute('href'),page.url());
  need(accountURL(detail.href));
  const id = /\/sessions\/([0-7][0-9A-HJKMNP-TV-Z]{25})\/?$/.exec(detail.href)?.[1]; need(id);
  await row.click(); need(page.url() === detail.href);
  await page.getByText(actor.device,{exact:true}).waitFor({state:'visible'});
  return id;
}
function accountURL(raw) {
  const u = new URL(raw);
  return u.origin === mas && !u.username && !u.password && !u.search && u.pathname.startsWith('/account/') &&
    (!u.hash || /^#\/[A-Za-z0-9/-]*$/.test(u.hash));
}
// originalDigest must come from the independent INSTALL witness, not this phase.
function compareOriginal(phase, identityPin, sessions, originalDigest) {
  need(hex.test(identityPin) && Object.keys(sessions).length === 2 && members.every(r => /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(sessions[r])) &&
    sessions[members[0]] !== sessions[members[1]]);
  const pin = digest([identityPin,...members.map(r=>sessions[r])]);
  need(phase === 'install' ? originalDigest === null : ['reboot','restore'].includes(phase) && pin === originalDigest);
  return pin;
}
// Read half only. Same v2 case/closure check before and after both user-visible
// observations. visit supplies an already signed-in isolated context for role; no
// bootstrap or token issuer is passed here. This returns a private comparison pin,
// not a phase result (current nonmember refusal and lifecycle isolation also required).
async function memberProjection(binding, verify, phase, site, actors, readLinks, visit, installPin) {
  need(binding.case === 'matrix-authentication-service--workflow--web--browser' &&
    ['manifestSha256','sourceClosureSha256','imageSha256','chromiumSha256'].every(k=>hex.test(binding[k])) &&
    site.releaseSha256 === binding.imageSha256 &&
    (phase === 'install' ? installPin === null : ['reboot','restore'].includes(phase) && hex.test(installPin)));
  await verify();
  const before = originalPin(site,actors,await readLinks(linkedUsersQuery));
  const sessions = {};
  for (const role of members) {
    await visit(role,async page=>{
      need(!Object.hasOwn(sessions,role));
      sessions[role] = await accountRecord(page,actors[role]);
    });
  }
  need(before === originalPin(site,actors,await readLinks(linkedUsersQuery)));
  await verify();
  return compareOriginal(phase,digest([before,binding.manifestSha256,binding.sourceClosureSha256,binding.chromiumSha256]),sessions,installPin);
}
module.exports = {linkedUsersQuery, originalPin, reserveEnrollment, upstreamState, observeReturn, denialPage, accountRecord, compareOriginal, validLogin, memberProjection};

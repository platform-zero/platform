'use strict';
// Separate pre-file witness. No native password, library route, account UI role,
// stored browser state, generic URL, or second login in the readback client.
const {createHash} = require('node:crypto');
const {fresh, nativeSubmit, parsed, one, need, cleanURL} = require('./guest_multi_origin.cjs');
const {authn, accountSSO} = require('./guest_searxng.cjs');
const C = require('./guest_seafile_contract.cjs');
const ui = require('./guest_seafile_ui.cjs');
const {origins} = require('./guest_seafile_phase.cjs');
const issuer = C.AUTH + '/realms/p0v3', oidc = issuer + '/protocol/openid-connect/';
const account = issuer + '/account/', required = issuer + '/login-actions/required-action';
const mailAction = issuer + '/login-actions/action-token';
const actions = ['UPDATE_PASSWORD','CONFIGURE_TOTP'], verify = 'VERIFY_EMAIL';
const witnessStep = async (label, f) => { try { return await f(); } catch { throw new Error(label); } };
const bounded = v => typeof v === 'string' && /^[A-Za-z0-9._~+/=-]{1,4096}$/.test(v);

// Only used on INSTALL. Bind all native form actions to the tab of the
// actual p0v3-edge login. A GET for VERIFY_EMAIL itself can send a message;
// don't refresh the page, follow a resend link or repeat a POST on timeout.
function enrollment() {
  const spent = new Set(), viewed = new Set();
  let tab, armed, manual, manualUsed = false, link, redeemed = false, finalScreen = false;
  const continuation = u => u.origin + u.pathname === required && one(u.searchParams,'client_id','p0v3-edge') &&
    one(u.searchParams,'tab_id',tab) && u.searchParams.getAll('client_data').length === 1 &&
    [...u.searchParams].every(([k,v]) => ['client_id','tab_id','client_data'].includes(k) && one(u.searchParams,k,v) && bounded(v));
  const matches = (u,exec) => u.origin + u.pathname === required &&
    one(u.searchParams,'client_id','p0v3-edge') && one(u.searchParams,'tab_id',tab) &&
    one(u.searchParams,'execution',exec) && [...u.searchParams].every(([k,v]) =>
      ['client_id','tab_id','execution','session_code','client_data','mode'].includes(k) &&
      one(u.searchParams,k,v) && bounded(v));
  return {
    bindTab(t) { need(!tab && bounded(t)); tab = t; },
    matches(url,exec) { return matches(parsed(url),exec); },
    arm(url,exec) {
      const u = parsed(url); need(tab && !armed && actions.includes(exec) && !spent.has(exec) && matches(u,exec) &&
        !u.searchParams.has('mode') && bounded(u.searchParams.get('session_code')));
      armed = url;
    },
    manual(url) { const u = parsed(url); need(!manual && !manualUsed && !spent.has(actions[1]) &&
      matches(u,actions[1]) && one(u.searchParams,'mode','manual')); manual = url; },
    link(url) {
      // The admitted host mail parser has already checked the unique message,
      // From/To and original subject/email claims. Keycloak authenticates the token.
      const u = parsed(url), q = u.searchParams;
      // The stock 26.8.1 mail builder emits the original tab, not an execution override.
      need(spent.size === 2 && !link && !redeemed && url.length < 8192 && u.origin + u.pathname === mailAction &&
        one(q,'client_id','p0v3-edge') && one(q,'tab_id',tab) &&
        q.getAll('key').length === 1 && /^[\w-]+\.[\w-]+\.[\w-]+$/.test(q.get('key')) &&
        [...q.keys()].every(k=>['key','client_id','tab_id','client_data'].includes(k) && q.getAll(k).length===1) &&
        (!q.has('client_data') || bounded(q.get('client_data'))));
      link = url;
    },
    redeemed: () => redeemed,
    continuation: url => continuation(parsed(url)),
    policy(u,method) {
      if (!tab) return false;
      if (redeemed) {
        if (method !== 'GET' || finalScreen || !continuation(u)) return false;
        finalScreen = true; return true;
      }
      if (method === 'GET' && u.href === link) { redeemed = true; link = null; return true; }
      const exec = u.searchParams.get('execution');
      if (!matches(u,exec) || ![...actions,verify].includes(exec) || spent.has(exec)) return false;
      if (method === 'GET' && u.href === manual) { manual = null; manualUsed = true; return true; }
      if (u.searchParams.has('mode')) return false;
      if (method === 'GET' && !viewed.has(exec) && (exec !== verify || spent.size === 2)) {
        viewed.add(exec); return true;
      }
      if (method !== 'POST' || u.href !== armed) return false;
      armed = null; spent.add(exec); return true;
    },
  };
}

// Observe only the requests made by the existing one-use flow. The labels
// describe progress, not token acceptance. Do not retain URLs or responses.
async function observeMailReturn(page, gate, setup, link, finish) {
  let stage = 'mail-not-requested', directInfo = false;
  const positions = ['mail-not-requested','mail-no-response','mail-issuer-response',
                     'mail-continuation','mail-callback','mail-return'];
  const advance = next => { if (positions.indexOf(next) > positions.indexOf(stage)) stage = next; };
  const main = r => r?.method() === 'GET' && r.isNavigationRequest() && r.frame() === page.mainFrame();
  const direct = r => main(r) && r.url() === link && !r.redirectedFrom();
  const continuation = r => main(r) && direct(r.redirectedFrom()) && setup.continuation(r.url());
  const callback = r => main(r) && gate.callback(parsed(r.url())) &&
    (direct(r.redirectedFrom()) || continuation(r.redirectedFrom()));
  const onRequest = r => { try { if (direct(r)) advance('mail-no-response'); } catch {} };
  const onResponse = reply => {
    try {
      const r = reply.request();
      if (reply.fromServiceWorker()) return;
      if (direct(r)) {
        advance('mail-issuer-response');
        directInfo = reply.status() === 200;
      }
      else if (continuation(r)) advance('mail-continuation');
      else if (callback(r)) advance('mail-callback');
      else if (main(r) && r.url() === C.LOGIN && callback(r.redirectedFrom())) advance('mail-return');
    } catch { /* ignored, never diagnostic evidence */ }
  };
  page.on('request', onRequest); page.on('response', onResponse);
  try { return await finish(); }
  catch {
    // The stock 26.8.1 fresh-session branch offers a second action. It is
    // not completion, is not part of this attempt, and must never be followed.
    if (stage === 'mail-issuer-response' && directInfo) {
      try {
        if (page.url() === link && await page.locator('#kc-info-message').isVisible() &&
            await page.getByRole('heading',{name:'Email address validation',exact:true}).isVisible() && page.url() === link &&
            stage === 'mail-issuer-response')
          stage = 'mail-confirmation-required';
      } catch { /* keep the last proved response stage */ }
    }
    throw new Error('seafile-identity-' + stage);
  }
  finally { page.off('request', onRequest); page.off('response', onResponse); }
}

// Read only the cookie scoped to the issuer action path from the current
// browser context. This proves browser continuity, not issuer token/session
// acceptance. The short-lived pin stays in this closure, never in a receipt.
async function guardOriginalMailSession(page, doc) {
  async function sample() {
    try {
      const u = parsed(doc);
      need(page.url() === doc && u.origin + u.pathname === required);
      const cookies = await page.context().cookies(mailAction);
      need(page.url() === doc);
      const candidates = cookies.filter(c => c.name === 'AUTH_SESSION_ID');
      if (!candidates.length) return null;
      const [c] = candidates;
      need(candidates.length === 1 && c.domain === new URL(C.AUTH).hostname && c.path === '/realms/p0v3/' &&
        c.httpOnly === true && c.secure === true && c.sameSite === 'None' && typeof c.value === 'string' &&
        c.value.length > 0 && c.value.length <= 4096);
      return createHash('sha256').update(c.value).digest('hex');
    } catch { throw Error('seafile-identity-mail-session-unbound'); }
  }
  const before = await sample();
  if (before === null) throw Error('seafile-identity-mail-session-absent');
  return async () => {
    const now = await sample();
    if (now === null) throw Error('seafile-identity-mail-session-absent');
    if (now !== before) throw Error('seafile-identity-mail-session-unbound');
  };
}

async function firstLogin(page, gate, setup, actor, grant) {
  const initial=await ui.loginScreen(page,C.LOGIN);
  const password = await grant('temporary-password'); need(C.hex(password));
  await nativeSubmit(page,'#kc-form-login',initial.doc,u=>u===initial.action && authn(u),{username:actor.login,password},gate.edgeForm);
  const seen = new Set();
  for (let i=0; i<2; i++) {
    const next = page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');
    await next.waitFor(); const id = await next.getAttribute('id');
    need(!seen.has(id)); seen.add(id);
    const change = id === 'kc-passwd-update-form', exec = actions[change ? 0 : 1];
    need(change || id === 'kc-totp-settings-form');
    const valid = url => setup.matches(url,exec);
    need(valid(await next.evaluate(f=>f.action)) && parsed(page.url()).origin === C.AUTH);
    let fields;
    if (change) {
      const replacement = await grant('change-password'); need(C.hex(replacement) && replacement !== password);
      fields = {'password-new':replacement,'password-confirm':replacement};
    } else {
      await page.locator('#kc-totp-secret-qr-code').waitFor({state:'visible'});
      const manual = page.locator('a#mode-manual'), url = new URL(await manual.getAttribute('href'),page.url()).href;
      setup.manual(url); await manual.click(); need(page.url() === url);
      const key = page.locator('#kc-totp-secret-key:visible');
      const seed = (await key.innerText()).replace(/\s+/g,'').toUpperCase(); need(/^[A-Z2-7]{16,128}$/.test(seed));
      const otp = await grant('enroll-totp',{seed}); need(typeof otp === 'string' && /^\d{6}$/.test(otp)); fields = {totp:otp};
    }
    await nativeSubmit(page,'#'+id,page.url(),valid,fields,url=>setup.arm(url,exec));
  }
  await page.waitForURL(url=>setup.matches(url.href,verify));
  await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
  const instructions = await page.locator('p.instruction').allInnerTexts();
  const phrase = 'has been sent to your address '+actor.email;
  need(instructions.some(text=>{
    const at = text.indexOf(phrase);
    return at >= 0 && /^(?:[.,;]?(?:\s|$))/.test(text.slice(at+phrase.length));
  }));
  const doc = page.url();
  need(setup.matches(doc,verify));
  const recheck = await guardOriginalMailSession(page,doc);
  const url = await grant('redeem-mail');
  await recheck();
  await witnessStep('seafile-identity-mail-link', () => setup.link(url));
  const cb = await observeMailReturn(page,gate,setup,url, () =>
    ui.edgeReturn(page,gate,()=>page.goto(url,{waitUntil:'domcontentloaded'})));
  // 26.8.1 may redirect through required-action with no execution after
  // consuming the link. This is a one-shot same-tab finish, never a resend.
  let redemption = cb.redirectedFrom(), target = cb.url();
  const previous = async (request, destination) => {
    const reply = await request?.response();
    need(request?.method()==='GET' && request.isNavigationRequest() && request.frame()===page.mainFrame() &&
      [302,303,307].includes(reply?.status()) && await reply.headerValue('location')===destination);
  };
  await witnessStep('seafile-identity-mail-chain', async () => {
    if (redemption && setup.continuation(redemption.url())) {
      await previous(redemption,target); target = redemption.url(); redemption = redemption.redirectedFrom();
    }
    need(redemption && !redemption.redirectedFrom() && redemption.url()===url);
    await previous(redemption,target);
  });
}

function consoleReadback() {
  const flow = accountSSO(); let exchanged = false, invalidWrite = false;
  return {
    policy(u,m,type,main,body) {
      if (u.origin !== C.AUTH) { if (m !== 'GET') invalidWrite = true; return false; }
      const doc = type === 'Document';
      if (m === 'GET' && ((!doc && u.pathname.startsWith('/resources/')) ||
        u.href === issuer+'/.well-known/openid-configuration' || ['login-status-iframe.html','login-status-iframe.html/init',
          '3p-cookies/step1.html','3p-cookies/step2.html'].some(s=>u.origin+u.pathname===oidc+s))) return true;
      const q = new URLSearchParams(body);
      const exchange = m === 'POST' && ['XHR','Fetch'].includes(type) &&
        [...q.keys()].every(k=>['client_id','grant_type','redirect_uri','code','code_verifier'].includes(k));
      const ok = main && (m === 'GET' || exchange) && flow(u,m,doc,body);
      if (m !== 'GET') { if (ok) exchanged = true; else invalidWrite = true; }
      return ok;
    },
    done() { need(exchanged && !invalidWrite); },
  };
}
async function witness(browser, packet, grant) {
  need(C.keys(packet,['phase','role','site','actors']));
  const {phase,role,site,actors} = packet, binding = C.actorPin(site,actors);
  need(C.roles.includes(role) && ['install','reboot','restore'].includes(phase) && browser.contexts().length===0);
  const setup = phase==='install' ? enrollment() : null, consoleGate = consoleReadback();
  const gate = C.actorGate(role,phase,C.LOGIN,actors.reader.email,setup);
  let readback = false;
  const bearer = await fresh(browser,origins,C.AUTH,(...args)=>(readback ? consoleGate : gate).policy(...args),async page=>{
    if (setup) await firstLogin(page,gate,setup,actors[role],grant);
    else await ui.edgeLogin(page,gate,role,actors[role],(_,name)=>grant(name));
    await witnessStep('seafile-identity-gateway', async () => {
      await ui.gateway(page,gate,actors[role]); gate.identityBound(); readback = true;
    });
    // Only the stock account client's own code exchange, not account REST,
    // account mutation or UI rendering. No new roles for the V4 readers.
    return witnessStep('seafile-identity-account', async () => {
      const [r] = await Promise.all([page.waitForResponse(r=>r.url()===oidc+'token' && r.request().method()==='POST' &&
        r.frame()===page.mainFrame()),page.goto(account,{waitUntil:'domcontentloaded'})]);
      await page.waitForURL(u=>cleanURL(u.href)===account);
      need(r.status()===200 && !r.request().redirectedFrom() && !r.fromServiceWorker());
      const data = await r.json(); consoleGate.done();
      need(data.token_type?.toLowerCase()==='bearer' && typeof data.access_token==='string' && /^[A-Za-z0-9_.-]{16,32768}$/.test(data.access_token));
      return data.access_token;
    });
  });
  need(browser.contexts().length===0);
  return {role,binding,bearer}; // private host pipe ONLY
}
module.exports = {witness,enrollment,consoleReadback,observeMailReturn,guardOriginalMailSession};

'use strict';
// Separate native first-use witness. No ntfy bearer, content or publisher custody.
const {fresh, nativeSubmit, parsed, one, need, cleanURL} = require('./guest_multi_origin.cjs');
const {authn,authorization,accountSSO} = require('./guest_searxng.cjs');
const {keys,APP,HASH,sha} = require('./guest_ntfy_oracle.cjs');
const {guard,groupLogin,groupProof,HOME,AUTH,EDGE,CALLBACK,ROSTER}=require('./guest_ntfy_edge.cjs');
const origins=[APP,AUTH,EDGE];
const issuer = AUTH + '/realms/p0v3', oidc = issuer + '/protocol/openid-connect/';
const account = issuer + '/account/', required = issuer + '/login-actions/required-action';
const actions = ['UPDATE_PASSWORD','CONFIGURE_TOTP'], verify = 'VERIFY_EMAIL';
const bounded = v => typeof v === 'string' && /^[A-Za-z0-9._~+/=-]{1,4096}$/.test(v);

// Only used on INSTALL. Bind all native form actions to the tab of the
// actual p0v3-edge login. A GET for VERIFY_EMAIL itself can send a message;
// don't refresh the page, follow a resend link or repeat a POST on timeout.
function enrollment() {
  const spent = new Set(), viewed = new Set();
  let tab, armed, manual, manualUsed = false, link, redeemed = false, clientData, finished = false;
  const continuation = u => u.origin + u.pathname === required && !!clientData &&
    [...u.searchParams].length === 3 && one(u.searchParams,'client_id','p0v3-edge') &&
    one(u.searchParams,'tab_id',tab) && one(u.searchParams,'client_data',clientData);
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
      need(spent.size === 2 && !link && !redeemed && url.length < 8192 && u.origin + u.pathname === issuer+'/login-actions/action-token' &&
        one(q,'client_id','p0v3-edge') && one(q,'tab_id',tab) &&
        q.getAll('key').length === 1 && /^[\w-]+\.[\w-]+\.[\w-]+$/.test(q.get('key')) &&
        [...q.keys()].every(k=>['key','client_id','tab_id','client_data'].includes(k) && q.getAll(k).length===1) &&
        (!q.has('client_data') || bounded(q.get('client_data'))));
      clientData = q.get('client_data'); link = url;
    },
    redeemed: () => redeemed,
    followed: () => finished,
    continuation: url => continuation(parsed(url)),
    policy(u,method) {
      if (!tab) return false;
      if (redeemed) {
        if (finished || method !== 'GET' || !continuation(u)) return false;
        finished = true; return true;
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

async function firstLogin(page, gate, setup, actor, grant) {
  const start=await page.goto(HOME,{waitUntil:'domcontentloaded'});
  need(start?.status()===200 && authorization(parsed(page.url()),'p0v3-edge',CALLBACK,HOME));
  const first=start.request().redirectedFrom(), entry=first?.redirectedFrom();
  need(entry?.url()===HOME && !entry.redirectedFrom() && first.url()===EDGE+'/oauth2/start?rd='+encodeURIComponent(HOME));
  const password=await grant('temporary-password');need(HASH.test(password));
  await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:actor.login,password},gate.arm);
  const seen = new Set();
  for (let i=0; i<2; i++) {
    const next = page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');
    await next.waitFor(); const id = await next.getAttribute('id');
    need(!seen.has(id)); seen.add(id);
    const change = id === 'kc-passwd-update-form', exec = actions[change ? 0 : 1];
    need(change || id === 'kc-totp-settings-form');
    const valid = url => setup.matches(url,exec);
    need(valid(await next.evaluate(f=>f.action)) && parsed(page.url()).origin === AUTH);
    let fields;
    if (change) {
      const replacement = await grant('change-password'); need(HASH.test(replacement) && replacement !== password);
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
  const url = await grant('redeem-mail'); setup.link(url);
  const home=await page.goto(url,{waitUntil:'domcontentloaded'}), cb=home?.request().redirectedFrom();
  await checkMailReturn(page,gate,setup,url,home,cb);
  gate.admitted();
}

async function checkMailReturn(page,gate,setup,link,home,cb) {
  const main = r => r?.method()==='GET' && r.isNavigationRequest() && r.frame()===page.mainFrame();
  const transition = async (r,to) => {
    need(main(r));
    const reply = await r.response();
    need(reply && !reply.fromServiceWorker() && [302,303,307].includes(reply.status()) &&
      await reply.headerValue('location')===to);
  };
  need(setup.redeemed() && home?.status()===200 && !home.fromServiceWorker() && home.url()===HOME &&
    main(home.request()) && cb && gate.callback(cb.url()));
  await transition(cb,HOME);
  let previous = cb.redirectedFrom(), to = cb.url();
  if (previous && setup.continuation(previous.url())) {
    need(setup.followed());
    await transition(previous,to); to = previous.url(); previous = previous.redirectedFrom();
  } else need(!setup.followed());
  need(previous && !previous.redirectedFrom() && previous.url()===link);
  await transition(previous,to);
}

function consoleReadback() {
  const flow = accountSSO(); let exchanged = false, invalidWrite = false;
  return {
    policy(u,m,type,main,body) {
      if (u.origin !== AUTH) { if (m !== 'GET') invalidWrite = true; return false; }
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
  need(keys(packet,['phase','role','site','actors']));
  const {phase,role,site,actors}=packet, binding=sha(JSON.stringify([site,...Object.keys(ROSTER).map(r=>[r,actors[r].subject,actors[r].login,actors[r].email])]));
  need(Object.hasOwn(ROSTER,role) && keys(actors,Object.keys(ROSTER)) && ['install','reboot','restore'].includes(phase) && browser.contexts().length===0);
  const subject={};for(const r of Object.keys(ROSTER)){const a=actors[r];need(a.login===ROSTER[r] && a.email===a.login+'@p0.home.arpa');subject[r]=a.subject;}
  need(subject.subscriber!==subject.nonsubscriber);
  const setup = phase==='install' ? enrollment() : null, consoleGate = consoleReadback();
  const gate=guard(role,setup);let readback=false;
  const bearer=await fresh(browser,origins,AUTH,(u,m,t,main,body)=>readback ? consoleGate.policy(u,m,t,main,body) : gate.policy(u,m,t,main,{},body),async page=>{
    if(setup){await firstLogin(page,gate,setup,actors[role],grant);await groupProof(page,role,{subject});}
    else await groupLogin(page,role,{subject,password:()=>grant('enrolled-password'),otp:()=>grant('original-otp')},gate);
    readback=true;
    // Only the stock account client's own code exchange, not account REST,
    // account mutation or UI rendering. No other issuer or native grant.
    const [r] = await Promise.all([page.waitForResponse(r=>r.url()===oidc+'token' && r.request().method()==='POST' &&
      r.frame()===page.mainFrame()),page.goto(account,{waitUntil:'domcontentloaded'})]);
    await page.waitForURL(u=>cleanURL(u.href)===account);
    need(r.status()===200 && !r.request().redirectedFrom() && !r.fromServiceWorker());
    const data = await r.json(); consoleGate.done();
    need(data.token_type?.toLowerCase()==='bearer' && typeof data.access_token==='string' && /^[A-Za-z0-9_.-]{16,32768}$/.test(data.access_token));
    return data.access_token;
  });
  need(browser.contexts().length===0);
  return {role,binding,bearer}; // private host pipe ONLY
}
module.exports = {witness,enrollment,checkMailReturn,consoleReadback};

'use strict';
// Internal step for the v2 owner of the admitted browser/guest; no CLI, launch,
// receipt writer, origin override, caller session or recovery provisioning.
const {fresh,nativeSubmit,need,cleanURL} = require('./guest_multi_origin.cjs');
const {authn} = require('./guest_searxng.cjs');
const {loginScreen,gateway} = require('./guest_seafile_ui.cjs'); // existing entry-parameterized GROUP challenge and auth-only read
const {enrollment,consoleReadback} = require('./guest_seafile_identity.cjs'); // p0v3-edge / account-console protocols only
const C=require('./guest_prometheus_contract.cjs'), history=require('./guest_prometheus_history.cjs');
const origins=Object.freeze([C.AUTH,C.EDGE,C.ORIGIN]);

async function firstUse(page,actor,gate,setup,grant) {
  const pass=await grant('temporary-password'); need(C.hex(pass));
  await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:actor.login,password:pass},gate.edgeForm);
  const seen=new Set();
  for(let i=0;i<2;i++) {
    const next=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible'); await next.waitFor();
    const id=await next.getAttribute('id');need(!seen.has(id));seen.add(id);
    const change=id==='kc-passwd-update-form', exec=change?'UPDATE_PASSWORD':'CONFIGURE_TOTP';
    need((change || id==='kc-totp-settings-form') && setup.matches(await next.evaluate(f=>f.action),exec));
    let fields;
    if(change) {
      const p=await grant('change-password');need(C.hex(p) && p!==pass);fields={'password-new':p,'password-confirm':p};
    } else {
      const manual=page.locator('a#mode-manual'), u=new URL(await manual.getAttribute('href'),page.url()).href;
      setup.manual(u);await manual.click();need(page.url()===u);
      const seed=(await page.locator('#kc-totp-secret-key:visible').innerText()).replace(/\s+/g,'').toUpperCase();
      need(/^[A-Z2-7]{16,128}$/.test(seed));const otp=await grant('enroll-totp',seed);need(/^\d{6}$/.test(otp));fields={totp:otp};
    }
    await nativeSubmit(page,'#'+id,page.url(),u=>setup.matches(u,exec),fields,u=>setup.arm(u,exec));
  }
  await page.waitForURL(u=>setup.matches(u.href,'VERIFY_EMAIL'));
  await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
  const phrase='has been sent to your address '+actor.email;
  need((await page.locator('p.instruction').allInnerTexts()).some(t=>{
    const at=t.indexOf(phrase);return at>=0 && /^[.,;]?(?:\s|$)/.test(t.slice(at+phrase.length));
  }));
  const url=await grant('redeem-mail');setup.link(url);
  return ()=>page.goto(url,{waitUntil:'domcontentloaded'});
}
async function returning(page,actor,gate,grant) {
  const pass=await grant('enrolled-password'); need(C.hex(pass));
  await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:actor.login,password:pass},gate.edgeForm);
  const form=page.locator('#kc-otp-login-form');await form.locator('input[name=otp]').waitFor({state:'visible'});
  const [doc,action]=await form.evaluate(f=>[f.ownerDocument.URL,f.action]);need(doc===page.url() && authn(action));
  const otp=await grant('original-otp');need(/^\d{6}$/.test(otp));
  return ()=>nativeSubmit(page,'#kc-otp-login-form',doc,u=>u===action && authn(u),{otp},gate.edgeForm);
}
function nav(r,page,url) {
  const req=r?.request();return req && r.url()===url && req.method()==='GET' && !r.fromServiceWorker() &&
    req.isNavigationRequest() && req.frame()===page.mainFrame();
}
async function checkIssuer(page,gate,actor) {
  const account=C.ISSUER+'/account/', token=C.ISSUER+'/protocol/openid-connect/token';gate.issuer();
  const [r]=await Promise.all([page.waitForResponse(r=>r.url()===token && r.request().method()==='POST' && r.frame()===page.mainFrame()),
    page.goto(account,{waitUntil:'domcontentloaded'})]);
  await page.waitForURL(u=>cleanURL(u.href)===account);need(r.status()===200 && !r.request().redirectedFrom() && !r.fromServiceWorker());
  const data=await r.json();need(data.token_type?.toLowerCase()==='bearer' && /^[\w.\-]{16,32768}$/.test(data.access_token));
  gate.userinfo();
  // Same issuer, this console's own exchange, never the gateway's authorization code.
  const matched=await page.evaluate(async ({url,account,bearer,actor})=>{
    if(location.origin+location.pathname!==account) return false;
    const r=await fetch(url,{headers:{Authorization:'Bearer '+bearer},credentials:'omit',redirect:'error',cache:'no-store'});
    if(r.status!==200 || r.url!==url) return false;
    const a=await r.json();return a.sub===actor.subject && a.preferred_username===actor.login && a.email===actor.email && a.email_verified===true;
  },{url:C.USERINFO,account,bearer:data.access_token,actor}); need(matched===true);
}
async function readResource(page,gate,role,first,original) {
  const r=await page.goto(C.ENTRY,{waitUntil:'domcontentloaded'});
  need(nav(r,page,C.ENTRY) && !r.request().redirectedFrom() && page.url()===C.ENTRY);
  if(role==='excluded') {
    need(r.status()===403 && ['','Forbidden'].includes((await r.text()).trim()) && !(await page.locator('table tbody tr,.cm-content').count()));
    return;
  }
  need(role==='operator' && r.status()===200);
  if(first) {
    // Guest's direct TLS response clock once. Neither recovery path reads a new Date.
    const date=await r.headerValue('date'),ms=Date.parse(date);need(Number.isFinite(ms) && new Date(ms).toUTCString()===date);
    gate.history(ms/1000);return history.originalWindow(page,ms/1000);
  }
  gate.history(original.window.end);await history.recoveredWindow(page,original.window);return original.window;
}
async function phase(input) {
  let stage='prometheus-inputs';
  try {
    const binding=C.inputs(input), {browser,custody,journal,phase,actors,original,phaseIntent}=input;
    const first=phase==='first-use';need(typeof custody==='function' && browser.contexts().length===0);
    let window;
    for(const role of [...C.roles,'visitor']) {
      stage='prometheus-'+role+'-challenge';
      // The v2 owner predecessor already changed password, enrolled OTP and verified mail.
      // Never replay that person's first use to reach another product.
      const actor=role==='visitor'?null:actors[role],setup=first && role==='excluded'?enrollment():null;
      const gate=C.gate(role,setup,consoleReadback());
      const spent=new Set();
      const grant=async (action,seed)=>{
        need(actor && !spent.has(action) && (setup?['temporary-password','change-password','enroll-totp','redeem-mail']:
          ['enrolled-password','original-otp']).includes(action));spent.add(action);
        if(setup) need(C.hex(await journal(role,action,phaseIntent))); // exclusive durable host ACK before custody or action
        return custody(role,action,seed);
      };
      await fresh(browser,origins,C.AUTH,gate.policy,async page=>{
        await loginScreen(page,C.ENTRY);
        if(!actor) {
          need(role==='visitor' && !(await page.locator('table tbody tr,.cm-content').count()));
          await gateway(page,gate,null);gate.done();return;
        }
        stage='prometheus-'+role+'-identity';
        const finish=setup?await firstUse(page,actor,gate,setup,grant):await returning(page,actor,gate,grant);
        const [reply]=await Promise.all([page.waitForResponse(r=>nav(r,page,C.ENTRY) &&
          r.request().redirectedFrom() && gate.callback(new URL(r.request().redirectedFrom().url()))),finish()]);
        const code=role==='operator'?200:403,cb=await reply.request().redirectedFrom().response();
        need(reply.status()===code && [302,303,307].includes(cb?.status()) && await cb.headerValue('location')===C.ENTRY);
        await page.waitForURL(C.ENTRY); await gateway(page,gate,actor);
        stage='prometheus-'+role+'-resource';
        const observed=await readResource(page,gate,role,first,original);
        if(role==='operator') window=observed;
        stage='prometheus-'+role+'-verified';await checkIssuer(page,gate,actor);gate.done();
      });
      need(browser.contexts().length===0);
    }
    const oracle={binding,installIntent:first?phaseIntent:original.installIntent,window};
    const pin=C.oraclePin(oracle);need(first || pin===input.installOraclePin);
    return {oracle,oraclePin:pin}; // private host handoff ONLY; not an appliance result
  } catch (_) { throw Error(stage); }
}
module.exports={phase,origins,readResource,checkIssuer};

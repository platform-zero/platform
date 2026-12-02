'use strict';
// Internal v2 phase body, not an executor. Only normal login of ALREADY enrolled
// original subjects. The gate owns first-use, isolation, TLS, and durable intents.
const {fresh,nativeSubmit,need,parsed,cleanURL,one} = require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback} = require('./guest_searxng.cjs');
const C = require('./guest_alertmanager_contract.cjs');
const {APP,AUTH,EDGE,HOME,SESSION} = C, CALLBACK=EDGE+'/oauth2/callback';
const api = w => '/api/v2/silence/'+w.silenceId;
const statusFor = role => role==='operator' ? 200 : 403;
const redirect = r => r && [302,303,307].includes(r.status());
const documentGET = (r,page,url) => r && !r.fromServiceWorker() && cleanURL(r.url())===url &&
  r.request().method()==='GET' && r.request().isNavigationRequest() && r.frame()===page.mainFrame();

// Per-hop policy for guest_multi_origin.fresh. Never allow a product write,
// an arbitrary API path, or a login form POST after the original OTP submit.
function actorGate(role,w) {
  need([...C.roles,'anonymous'].includes(role));
  let hop='entry', state, tab, armed=null, posts=0, unexpectedWrite=false;
  const guard = {
    arm(url) {
      const u=parsed(url);
      need(role!=='anonymous' && hop==='login' && authn(url) && armed===null && posts<2);
      if (posts===0) tab=u.searchParams.get('tab_id');
      need(one(u.searchParams,'tab_id',tab)); armed=url;
    },
    callback: u=>validCallback(u,state),
    bound() { need(hop==='session' && posts===2); hop='bound'; },
    done() { need(!unexpectedWrite && (role==='anonymous' ? hop==='login' && posts===0 : hop==='detail' && posts===2)); },
    policy(u,m,type,main) {
      const doc=main && type==='Document';
      if (u.origin===APP && m==='GET' && main) {
        if (doc && u.href===HOME) {
          if (hop==='entry') { hop='start'; return true; }
          if (hop==='callback') { hop='returned'; return true; }
          if (hop==='bound') { hop='detail'; return true; }
        }
        if (role!=='operator' || hop!=='detail' || type==='Document') return false;
        if (['XHR','Fetch'].includes(type)) return !u.search && [api(w),'/api/v2/status','/api/v2/silences'].includes(u.pathname);
        return ['Script','Stylesheet','Font','Image'].includes(type) && !u.search &&
          (/^\/(?:static|lib|assets)\/[a-zA-Z0-9_./-]+$/.test(u.pathname) || ['/script.js','/styles.css','/favicon.ico'].includes(u.pathname));
      }
      if (u.origin===EDGE && doc && m==='GET' && role!=='anonymous') {
        if (hop==='login' && posts===2 && validCallback(u,state)) { hop='callback'; return true; }
        if (hop==='returned' && u.href===SESSION) { hop='session'; return true; }
      }
      if (u.origin!==AUTH) return false;
      if (m==='GET' && main && type!=='Document' && /^\/resources\//.test(u.pathname)) return true;
      if (m==='GET' && doc && hop==='start' && authorization(u,'p0v3-edge',CALLBACK,HOME)) {
        state=u.searchParams.get('state'); hop='login'; return true;
      }
      if (!doc || role==='anonymous' || hop!=='login') return false;
      if (posts===1 && m==='GET' && u.pathname==='/realms/p0v3/login-actions/authenticate' &&
          one(u.searchParams,'client_id','p0v3-edge') && one(u.searchParams,'tab_id',tab) &&
          [...u.searchParams.keys()].every(k=>['client_id','tab_id','execution','client_data','session_code'].includes(k))) return true;
      if (m==='POST' && u.href===armed && authn(armed)) { armed=null; posts++; return true; }
      return false;
    },
  };
  const allow=guard.policy;
  guard.policy=(u,m,type,main)=>{
    const ok=allow(u,m,type,main); if (!ok && m!=='GET') unexpectedWrite=true;
    return ok;
  };
  return guard;
}
async function body(page) {
  return page.locator('body').evaluate(el=>{ const text=el.innerText; return text.length<=65536 ? text : null; });
}
async function loginForm(page,target) {
  const r=await page.goto(target,{waitUntil:'domcontentloaded'});
  need(r?.status()===200 && documentGET(r,page,cleanURL(page.url())) && authorization(parsed(cleanURL(page.url())),'p0v3-edge',CALLBACK,HOME));
  const prev=r.request().redirectedFrom(), redir=await prev?.response();
  need(!prev?.redirectedFrom() && documentGET(redir,page,HOME) && redirect(redir) && await redir.headerValue('location')===cleanURL(r.url()));
  const form=page.locator('#kc-form-login'); await form.waitFor({state:'visible'});
  need(authn(await form.evaluate(f=>f.action)) && await form.locator('[name=username]').inputValue()==='' && await form.locator('[name=password]').inputValue()==='');
}
async function login(page,role,actor,gate,spend,w) {
  await loginForm(page,HOME);
  // spend is a private gate capability: exclusively journal the phase/role/form
  // attempt BEFORE releasing the original factor. No retry on ambiguous return.
  const password=await spend(role,'enrolled-password'); need(typeof password==='string' && /^[a-f0-9]{64}$/.test(password));
  await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:actor.login,password},gate.arm);
  const form=page.locator('#kc-otp-login-form'); await form.locator('[name=otp]').waitFor({state:'visible'});
  const [doc,action]=await form.evaluate(f=>[f.ownerDocument.URL,f.action]);
  need(page.url()===doc && parsed(doc).origin===AUTH && authn(action));
  const otp=await spend(role,'original-otp'); need(typeof otp==='string' && /^[0-9]{6}$/.test(otp));
  const [entry]=await Promise.all([page.waitForResponse(r=>documentGET(r,page,HOME) && !!r.request().redirectedFrom()),
    nativeSubmit(page,'#kc-otp-login-form',doc,url=>url===action && authn(url),{otp},gate.arm)]);
  const cb=entry.request().redirectedFrom(), reply=await cb.response();
  need(entry.status()===statusFor(role) && cb.method()==='GET' && cb.frame()===page.mainFrame() &&
    gate.callback(parsed(cb.url())) && redirect(reply) && await reply.headerValue('location')===HOME);
  await page.waitForURL(u=>u.href===HOME || (role==='operator' && u.origin===APP && u.pathname==='/' && !u.search && u.hash.startsWith('#/')));
  if (role==='excluded') C.noMarkers(w,await body(page));
}
async function verifySession(page,role,actor,gate) {
  const r=await page.goto(SESSION,{waitUntil:'commit'});
  need(documentGET(r,page,SESSION) && !r.request().redirectedFrom() && !await r.headerValue('location'));
  const headers={};
  for (const k of ['user','preferred-username','email','groups']) headers[k]=await r.headerValues('x-auth-request-'+k);
  C.session(role,actor,r.status(),headers); gate.bound();
}
async function observeDetail(page,role,w) {
  const url=C.detail(w), r=await page.goto(url,{waitUntil:'domcontentloaded'});
  need(documentGET(r,page,HOME) && !r.request().redirectedFrom() && page.url()===url && r.status()===statusFor(role));
  if (role==='excluded') { C.noMarkers(w,await body(page)); return; }
  need(role==='operator');
  await page.getByText(w.silenceComment,{exact:true}).first().waitFor({state:'visible'});
  C.rendered(w,page.url(),await body(page));
  // Stock v0.34.2 Views.SilenceView.Views.formGroup renders one label and
  // one value column. A matcher elsewhere on the page is not this silence's.
  const labels=['ID','Created by','Comment','Matchers'];
  const fields=await page.locator('.form-group.row:visible').evaluateAll((rows,labels)=>{
    if(rows.length>32)return null;
    const seen={};
    for(const row of rows){
      const names=row.querySelectorAll(':scope > label.col-form-label');
      if(names.length!==1 || !names[0].checkVisibility())continue;
      const name=names[0].innerText.trim(); if(!labels.includes(name))continue;
      const values=row.querySelectorAll(':scope > div.col-10');
      if(Object.hasOwn(seen,name) || values.length!==1 || !values[0].checkVisibility())return null;
      const text=values[0].innerText.trim(); if(text.length>256)return null;
      seen[name]=text;
    }
    return seen;
  },labels);
  need(fields && fields.ID===w.silenceId && fields['Created by']===w.silenceCreatedBy && fields.Comment===w.silenceComment &&
    fields.Matchers==='case='+JSON.stringify(w.silenceMatchers[0].value));
  // Corroborate, don't substitute for rendering. Bound bytes before JSON parse;
  // read exactly this UUID, never query alerts or notification receivers.
  const result=await page.evaluate(async ({url,path})=>{
    if (location.href!==url) throw Error('detail changed');
    const r=await fetch(path,{method:'GET',redirect:'error',credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(10000)});
    if (r.status!==200 || r.url!==location.origin+path) throw Error('silence unavailable');
    const reader=r.body.getReader(), decoder=new TextDecoder('utf-8',{fatal:true}); let text='',size=0;
    for (;;) {
      const {value,done}=await reader.read(); if (done) break;
      if ((size+=value.length)>16384) { await reader.cancel(); throw Error('silence oversized'); }
      text+=decoder.decode(value,{stream:true});
    }
    return JSON.parse(text+decoder.decode());
  },{url,path:api(w)});
  C.row(w,result);
}
function loginFactors(phase,journal,originalFactor) {
  need(['install','reboot','restore'].includes(phase) && typeof journal==='function' && typeof originalFactor==='function');
  const spent=new Set();
  return async (role,slot)=>{
    need(C.roles.includes(role) && ['enrolled-password','original-otp'].includes(slot));
    const key=[phase,role,slot].join('-'); need(!spent.has(key)); spent.add(key);
    await journal(key); // enclosing gate: durable exclusive intent; also refuses a prior process's attempt
    return originalFactor(role,slot);
  };
}
async function runPhase({browser,journal,originalFactor,...inputs}) {
  const {w,pin}=C.bind(inputs);
  const spend=loginFactors(inputs.phase,journal,originalFactor);
  need(browser.contexts().length===0);
  for (const role of [...C.roles,'anonymous']) {
    const gate=actorGate(role,w);
    await fresh(browser,[APP,AUTH,EDGE],AUTH,gate.policy,async page=>{
      if (role==='anonymous') {
        await loginForm(page,C.detail(w)); C.noMarkers(w,await body(page));
      } else {
        const actor=inputs.actors[role];
        await login(page,role,actor,gate,spend,w); await verifySession(page,role,actor,gate);
        await observeDetail(page,role,w);
      }
    });
    gate.done(); need(browser.contexts().length===0);
  }
  return pin; // enclosing case compares and retains INSTALL pin, not a receipt
}
async function silencePhase(inputs) {
  try { return await runPhase(inputs); }
  catch (_) { throw Error('alertmanager-silence-phase-refused'); } // never propagate Playwright URLs, form values or raw responses
}
module.exports={silencePhase,actorGate,observeDetail,verifySession,loginForm,loginFactors};

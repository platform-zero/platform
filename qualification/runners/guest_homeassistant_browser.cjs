'use strict';
// Internal host transport consumer, not a second controller or a runnable case.
const multi=require('./guest_multi_origin.cjs');
const {need,nativeSubmit}=multi;
const {authorization,authn,validCallback}=require('./guest_searxng.cjs');
const {homePhase}=require('./guest_homeassistant_phase.cjs');
const {HOME,SESSION}=require('./guest_homeassistant_contract.cjs');
const {spend}=require('./guest_homeassistant_intent.cjs');
const AUTH='https://auth.p0.home.arpa',CALLBACK='https://keycloak-auth.p0.home.arpa/oauth2/callback',entry=HOME+'/';
function edgeGate(app,enroll=null) {
  let hop='entry',state,form,posts=0;
  const callback=u=>validCallback(u,state);
  return {callback,arm(url){need(hop==='issuer' && !form && posts<(enroll?1:2) && authn(url));form=url;if(enroll)enroll.bind(new URL(url).searchParams.get('tab_id')); },
    policy(u,method,type,main,body){
      const doc=type==='Document' && main;
      if(hop==='entry' && doc && method==='GET' && u.href===entry){hop='start';return true;}
      if(u.origin===AUTH){
        if(method==='GET' && type!=='Document')return u.pathname.startsWith('/resources/') || u.pathname==='/favicon.ico';
        if(hop==='start' && doc && method==='GET' && authorization(u,'p0v3-edge',CALLBACK,entry)){
          state=u.searchParams.get('state');hop='issuer';return true;
        }
        if(hop!=='issuer' || !doc)return false;
        if(enroll && posts===1)return enroll.hop(u,method);
        if(method==='GET' && posts===1 && u.pathname==='/realms/p0v3/login-actions/authenticate' &&
          u.searchParams.getAll('client_id').length===1 && u.searchParams.get('client_id')==='p0v3-edge' &&
          ['execution','tab_id'].every(k=>u.searchParams.getAll(k).length===1 && /^[A-Za-z0-9._~-]{1,4096}$/.test(u.searchParams.get(k))) &&
          [...u.searchParams.keys()].every(k=>['client_id','execution','tab_id','session_code','client_data'].includes(k)))return true;
        if(method==='POST' && u.href===form && authn(u.href)){form=null;posts++;return true;}
        return false;
      }
      if(hop==='issuer' && (enroll?posts===1 && enroll.redeemed():posts===2) && doc && method==='GET' && callback(u)){hop='callback';return true;}
      if(hop==='callback' && doc && method==='GET' && u.href===entry){hop='returned';return true;}
      if(hop==='returned' && doc && method==='GET' && u.href===SESSION){hop='session';return true;}
      return hop==='session' && app.policy(u,method,type,main,body);
    }};
}
async function edgeLogin(page,g,a,role,custody) {
  const r=await page.goto(entry,{waitUntil:'domcontentloaded'});const first=r?.request().redirectedFrom();
  need(r?.status()===200 && authorization(new URL(page.url()),'p0v3-edge',CALLBACK,entry) &&
    first?.url()===entry && first.frame()===page.mainFrame() && !first.redirectedFrom() &&
    [302,303,307].includes((await first.response())?.status()));
  const issuerForm='#kc-form-login';await page.locator(issuerForm).waitFor();
  const pass=await custody(role,'enrolled-issuer-password');need(typeof pass==='string' && pass.length>=8 && pass.length<=512);
  await nativeSubmit(page,issuerForm,page.url(),authn,{username:a.login,password:pass},g.arm);
  const otpForm='#kc-otp-login-form';await page.locator(otpForm+' input[name=otp]').waitFor();
  const doc=page.url(),action=await page.locator(otpForm).evaluate(f=>f.action);need(authn(action));
  const otp=await custody(role,'original-otp');need(typeof otp==='string' && /^\d{6}$/.test(otp));
  const [back]=await Promise.all([page.waitForResponse(r=>r.url()===entry && r.request().frame()===page.mainFrame() &&
    r.request().isNavigationRequest() && r.request().redirectedFrom() && g.callback(new URL(r.request().redirectedFrom().url()))),
    nativeSubmit(page,otpForm,doc,u=>u===action && authn(u),{otp},g.arm)]);
  const cb=await back.request().redirectedFrom().response();need(back.status()===200 && [302,303,307].includes(cb?.status()) &&
    await cb.headerValue('location')===entry);
}
async function runHome({browser,phase,site,actors,original,root,custody}) {
  need(typeof multi.freshHome==='function' && typeof custody==='function' && browser.contexts().length===0);
  const journal=phase==='install'?action=>{need(action==='reading-check');spend(root,phase,action);}:null;
  const withEdgePage=(role,app,work)=>{
    const g=edgeGate(app);
    return multi.freshHome(browser,g.policy,async page=>{await edgeLogin(page,g,actors[role],role,custody);await work(page);},app.connect);
  };
  try {
    return await homePhase({phase,site,actors,original,journal,withEdgePage,password:r=>custody(r,'original-native-password')});
  } catch (_) {throw Error('home-checklist-phase-refused');} // no private Playwright locators, frame data or login parameters in reports
}
module.exports={runHome,edgeGate};

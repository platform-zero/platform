'use strict';
// Same p0v3-edge flow as the canonical GROUP gate; never take a cookie or an owner session.
const {nativeSubmit,need,one,parsed}=require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback}=require('./guest_searxng.cjs');
const auth='https://auth.p0.home.arpa', realm=auth+'/realms/p0v3', edge='https://keycloak-auth.p0.home.arpa';
const callback=edge+'/oauth2/callback', session=edge+'/oauth2/auth';
const entry='https://notebooks.p0.home.arpa/hub/login?next=%2Fhub%2Fhome';
function action(raw,which,tab) {
  const u=parsed(raw),q=u.searchParams;
  return u.origin+u.pathname===realm+'/login-actions/required-action' && one(q,'client_id','p0v3-edge') &&
    one(q,'execution',which) && one(q,'tab_id',tab);
}
function mailLink(raw,sub,email) {
  const u=parsed(raw),q=u.searchParams; need(raw.length<8192 && u.origin+u.pathname===realm+'/login-actions/action-token' &&
    one(q,'client_id','p0v3-edge') && q.getAll('key').length===1 && /^[\w-]+\.[\w-]+\.[\w-]+$/.test(q.get('key')));
  // Routing preflight only; Keycloak must actually consume its signed action token.
  const p=JSON.parse(Buffer.from(q.get('key').split('.')[1],'base64url')); need(p.iss===realm && p.sub===sub && p.typ==='verify-email' && (p.eml??p.email)===email);
}
// Enforce the very same form at Chromium's per-hop interception point. Never
// let a live form, redirect or script choose another endpoint after the UI check.
function formGate(phase) {
  let post=null,redeem=null;
  function arm(url){need(post===null);post=url;}
  return {armForm:(_,url)=>arm(url), armLogin:(_,url)=>arm(url),
    armMail:(_,url)=>{need(phase==='install' && redeem===null);redeem=url;},
    policy(u,m,type,main){
      if(u.origin===auth && u.pathname==='/realms/p0v3/login-actions/action-token'){
        if(m!=='GET' || type!=='Document' || !main || u.href!==redeem)return false;
        redeem=null;return true;
      }
      if(phase!=='install' && u.origin===auth && u.pathname==='/realms/p0v3/login-actions/required-action')return false;
      if((u.origin===auth || (u.origin===parsed(entry).origin && u.pathname==='/hub/login')) && m!=='GET'){
        if(m!=='POST' || type!=='Document' || !main || u.href!==post)return false;
        post=null;return true;
      }
      return true;
    },done(){need(post===null && redeem===null);}};
}
async function edgeLogin(page,role,phase,sub,io,claim) {
  need(['alice','bob','outsider'].includes(role) && ['install','reboot','restore'].includes(phase) && page.url()==='about:blank' && !(await page.context().cookies()).length);
  const first=phase==='install', email=role+'@p0.home.arpa';
  const start=await page.goto(entry);need(start?.status()===200 && authorization(parsed(page.url()),'p0v3-edge',callback,entry));
  const state=parsed(page.url()).searchParams.get('state'); const form=page.locator('#kc-form-login');
  const target=await form.evaluate(f=>f.action); need(authn(target)); const tab=parsed(target).searchParams.get('tab_id');
  const grant=(kind,arg)=>io.grant(role,kind,arg), arm=u=>io.armForm(role,u);
  const password=await grant(first?'issuer-initial':'issuer-enrolled');need(/^[a-f0-9]{64}$/.test(password));
  await nativeSubmit(page,'#kc-form-login',page.url(),u=>u===target,{username:role,password},arm);
  let finish;
  if(first){
    const seen=new Set();
    for(let i=0;i<2;i++){
      const f=page.locator('#kc-passwd-update-form:visible,#kc-totp-settings-form:visible'); await f.waitFor();
      const id=await f.getAttribute('id'), change=id==='kc-passwd-update-form';need(!seen.has(id) && (change || id==='kc-totp-settings-form'));seen.add(id);
      const which=change?'UPDATE_PASSWORD':'CONFIGURE_TOTP', valid=u=>action(u,which,tab); need(valid(page.url()));
      await claim((change?'change-':'enroll-')+role); let fields;
      if(change){const next=await grant('issuer-replacement');need(/^[a-f0-9]{64}$/.test(next) && next!==password);fields={'password-new':next,'password-confirm':next};}
      else {const manual=page.locator('a#mode-manual'); const url=new URL(await manual.getAttribute('href'),page.url());need(valid(url.href) && one(url.searchParams,'mode','manual'));
        await manual.click();need(page.url()===url.href);const seed=(await page.locator('#kc-totp-secret-key').innerText()).replace(/\s+/g,'').toUpperCase();need(/^[A-Z2-7]{16,128}$/.test(seed));
        const totp=await grant('enroll-totp',{seed});need(/^\d{6}$/.test(totp));fields={totp};}
      await nativeSubmit(page,'#'+id,page.url(),valid,fields,arm);
    }
    await page.waitForURL(u=>action(u.href,'VERIFY_EMAIL',tab));await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
    const texts=await page.locator('p.instruction').allInnerTexts();need(texts.some(s=>s.includes('has been sent to your address '+email) && /^(?:[.,;]?(?:\s|$))/.test(s.split('has been sent to your address '+email)[1])));
    await claim('redeem-'+role);const link=await grant('verification-link');mailLink(link,sub,email);io.armMail(role,link);
    finish=()=>page.goto(link,{waitUntil:'domcontentloaded'});
  } else {
    const otpForm=page.locator('#kc-otp-login-form');await otpForm.locator('input[name="otp"]').waitFor();
    const otpAction=await otpForm.evaluate(f=>f.action);need(authn(otpAction) && one(parsed(otpAction).searchParams,'tab_id',tab));
    const otp=await grant('original-otp');need(/^\d{6}$/.test(otp));finish=()=>nativeSubmit(page,'#kc-otp-login-form',page.url(),u=>u===otpAction,{otp},arm);
  }
  const [ret]=await Promise.all([page.waitForResponse(r=>r.url()===entry && r.frame()===page.mainFrame() && r.request().isNavigationRequest() && r.request().redirectedFrom() &&
    validCallback(parsed(r.request().redirectedFrom().url()),state)),finish()]);
  need(ret.status()===200);await page.waitForURL(entry);
  const r=await page.goto(session,{waitUntil:'commit'});need(r?.status()===202 && r.url()===session && !r.request().redirectedFrom());
  for(const [key,value] of Object.entries({'user':sub,'preferred-username':role,'groups':'notebooks-web','email':email})){
    const got=await r.headerValues('x-auth-request-'+key);need(got.length===1 && got[0]===value);
  }
  const back=await page.goto(entry);need(back?.status()===200 && page.url()===entry && !back.request().redirectedFrom());
}
module.exports={edgeLogin,mailLink,entry,formGate};

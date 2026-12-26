'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Browser observations only. Never log redirects, issuer form data or cookie values.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {credential,origin,issuer}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
const ledger=origin('firefly'), importer=origin('firefly-importer');
async function context(b){
  const c=await b.newContext({serviceWorkers:'block',viewport:{width:1480,height:960}});
  await c.route('**/*',r=>[issuer,ledger,importer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;
}
async function enter(c,site,status,entry='/'){
  assert.equal((await c.cookies(site)).length,0);
  const p=await c.newPage();p.setDefaultTimeout(supervision.limit(24000));
  const tour=p.locator('button.shepherd-cancel-icon:visible').first();await p.addLocatorHandler(tour,()=>tour.click());
  let auth=false,returned=false,passwordPosts=0;
  p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;
    if(u.origin===issuer&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))passwordPosts++;
    if(u.origin===issuer&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth'&&r.isNavigationRequest())auth||=
      q.get('client_id')===(site===ledger?'firefly-sso':'firefly-importer-sso')&&q.get('redirect_uri')===site+'/oauth2/callback'&&
      q.get('response_type')==='code'&&q.get('code_challenge_method')==='S256'&&/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')||'')&&!!q.get('state');});
  p.on('response',r=>{const u=new URL(r.url());if(u.origin===site&&u.pathname==='/oauth2/callback'&&r.request().isNavigationRequest())returned||=
    (status===403?r.status()===403:[302,303].includes(r.status()))&&u.searchParams.has('state')&&u.searchParams.has('code');});
  const end=await p.goto(site+entry);assert.equal(end.status(),status);assert.equal(new URL(p.url()).origin,site);
  assert(auth&&returned&&passwordPosts===0,'Expected a fresh finance S256 callback without another password');return p;
}
async function returning(b,state,at){
  const c=await context(b),id={user:state.user};
  assert(id.user&&state.password&&state.secret);
  const account=await accountPage(c,id,state,false,{role:'owner',email:mailbox(id.user)});
  const expected=fs.readFileSync(path.join(process.env.PW_SITE,'finance-sub'),'utf8').trim();assert.equal(account.subject,expected);
  at('warm ledger');
  const p=await enter(c,ledger,200);return {p,account};
}
async function exclusion(b,actor=null){
  const c=await context(b);try{
    const id=actor||credential('nonmember','issuer');
    const state=actor?{...actor,singleLogin:true}:{};
    const a=await accountPage(c,id,state,!actor,{role:'nonmember',email:mailbox(id.user)});
    if(actor)assert(a.subject===actor.subject&&state.submitted&&state.otpSubmitted);
    for(const site of [ledger,importer]){const p=await enter(c,site,403);await p.close();}
    return a.subject;
  } finally{await c.close();}
}
async function finish(p,account,accountPath){
  const c=p.context();const has=async(site,name)=>(await c.cookies(site)).some(x=>x.name===name);
  assert(await has(ledger,'__Host-firefly_sso'));assert(await has(ledger,'__Host-firefly_app'));
  // Issuer logout alone need not revoke the still-valid finance proxy lease.
  await logout(account.page);assert(await has(ledger,'__Host-firefly_sso'));
  const stages=new Set();p.on('response',r=>{const u=new URL(r.url());if(r.request().isNavigationRequest()&&[200,302,303].includes(r.status())){
    if(u.origin===ledger&&u.pathname==='/sso/logout')stages.add('ledger');
    if(u.origin===importer&&u.pathname==='/sso/finish-logout')stages.add('importer');}});
  await p.goto(ledger+'/sso/logout');assert(stages.has('ledger')&&stages.has('importer'),'both finance sign-outs required');
  assert(!await has(ledger,'__Host-firefly_sso')&&!await has(ledger,'__Host-firefly_app'));
  await p.goto(ledger+accountPath);await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
  return {issuerSubject:account.subject,warmLedger:true,issuerLogout:true,ledgerLogout:true,importerLogoutHop:stages.has('importer'),reprompt:true};
}
// Test the reverse order too, starting with live sessions at BOTH destinations.
async function importerExit(p,job,accountPath){
  const c=p.context(),has=async(site,name)=>(await c.cookies(site)).some(x=>x.name===name);
  const sessions=[[ledger,'__Host-firefly_sso'],[ledger,'__Host-firefly_app'],[importer,'__Host-firefly_importer_sso'],[importer,'__Host-firefly_importer_app']];
  for(const [site,name] of sessions)assert(await has(site,name),'missing live finance session: '+name);
  const realm=issuer+'/realms/p0v3';assert(await has(realm+'/account/','KEYCLOAK_SESSION'));
  await p.goto(importer+'/sso/logout');
  // Neither finance origin may retain its application or proxy cookie. The
  // issuer confirmation is a different user action, not an inferred logout.
  for(const [site,name] of sessions)assert(!await has(site,name),'finance logout retained '+name);
  assert.equal(new URL(p.url()).origin,issuer);assert.equal(new URL(p.url()).pathname,'/realms/p0v3/protocol/openid-connect/logout');
  assert(await has(realm+'/account/','KEYCLOAK_SESSION'));
  const button=p.getByRole('button',{name:/^(log|sign)\s*out$/i});
  assert(await button.isVisible(),'expected issuer logout confirmation button');await button.click();
  // Keycloak may display its signed-out confirmation with an explicit return link.
  const back=p.locator('a[href="'+ledger+'/sso/logged-out"]');if(new URL(p.url()).origin===issuer&&await back.isVisible())await back.click();
  await p.waitForURL(u=>u.origin===ledger&&u.pathname==='/sso/logged-out');assert(!await has(realm+'/account/','KEYCLOAK_SESSION'));
  for(const url of [ledger+accountPath,importer+'/configure-import/'+job]){
    await p.goto(url);await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
  }
  return {financeCookiesCleared:true,issuerConfirmedSeparately:true,ledgerReprompt:true,importerReprompt:true};
}
module.exports={returning,exclusion,finish,importerExit};

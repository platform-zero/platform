'use strict';
const {chromium}=require('../seafile/node_modules/playwright-core');
const {returningStep,resolverRules,issuer}=require('../../journey_core/browser.cjs');
const c=require('./contract.cjs');
const {need,origin,realm,human,uiReturn,cliReturn}=c;
const authorization=issuer+realm+'/protocol/openid-connect/auth';
const base=u=>u.origin+u.pathname;
const one=(p,key)=>{const all=p.getAll(key); need(all.length===1 && all[0]); return all[0];};
function checkAuthorization(url,callback) {
  const u=new URL(url), p=u.searchParams;
  need(base(u)===authorization&&!u.username&&!u.password&&!u.hash);
  need([uiReturn,cliReturn].includes(callback)&&one(p,'redirect_uri')===callback&&one(p,'client_id')===human);
  need(one(p,'response_type')==='code'&&one(p,'scope')==='openid'&&one(p,'code_challenge_method')==='S256');
  need(/^[A-Za-z0-9_-]{43}$/.test(one(p,'code_challenge')) && one(p,'nonce').length>=12);
  for(const k of ['request','request_uri','prompt','login_hint','kc_idp_hint']) need(!p.has(k));
  const state=one(p,'state'); need(state.length>=12); return state;
}
function checkCallback(url,callback,state) {
  const u=new URL(url),p=u.searchParams;
  need(base(u)===callback&&!u.hash&&!p.has('error')&&one(p,'state')===state);
  if(p.has('iss')) need(one(p,'iss')===issuer+realm);
  return one(p,'code');
}
function launch(f) {
  need(f.issuer===issuer+realm);
  // The namespace must already route the two approved TLS peers privately.
  // Never inherit ordinary-domain, proxy or ignore-certificate launch options.
  const rules=['MAP bao 127.0.0.1:8200','EXCLUDE 127.0.0.1',...resolverRules([new URL(issuer).hostname],443)];
  return chromium.launch({executablePath:'/usr/bin/chromium',chromiumSandbox:true,
    args:['--no-proxy-server','--disable-quic','--disable-background-networking','--host-resolver-rules='+rules.join(',')]});
}
async function context(browser,callback,guard) {
  const ctx=await browser.newContext({serviceWorkers:'block',acceptDownloads:false});
  ctx.setDefaultTimeout(18000);
  let refused=false;
  await ctx.route('**/*',async route=>{
    const r=route.request();
    try {
      need(!refused);
      const u=new URL(r.url());
      need(!u.username&&!u.password);
      if(u.origin===issuer) {
        need(!r.headers()['x-vault-token']&&!r.headers()['x-bao-token']);
        if(base(u)===authorization) checkAuthorization(u.href,callback);
        if(r.method()==='GET') need(u.pathname.startsWith(realm+'/')||u.pathname.startsWith('/resources/'));
        else need(r.method()==='POST' && [realm+'/login-actions/authenticate',realm+'/protocol/openid-connect/logout/logout-confirm'].includes(u.pathname));
      } else if(callback===cliReturn) need(base(u)===cliReturn && r.method()==='GET');
      else { need(u.origin===origin); guard(r,u); }
    } catch { refused=true; await route.abort(); return; }
    await route.continue();
  });
  return {ctx,verify:()=>need(!refused)};
}
const live=async ctx=>(await ctx.cookies(issuer+realm+'/account/')).some(k=>k.name==='KEYCLOAK_SESSION');
async function signIn(ctx,actor,callback,mode,start) {
  need(await live(ctx)===(mode==='sso'));
  const auth=ctx.waitForEvent('request',{predicate:r=>base(new URL(r.url()))===authorization});
  const returned=ctx.waitForEvent('request',{predicate:r=>base(new URL(r.url()))===callback});
  // Attach handlers before opening a popup: an existing issuer session can
  // redirect and close it before Playwright even reports a loaded document.
  returned.catch(()=>{});
  const [r,page]=await Promise.all([auth,start()]);
  const state=checkAuthorization(r.url(),callback);
  if(mode==='mfa') {
    for(const selector of ['#username','input[name=otp]']) {
      await page.locator(selector).waitFor();
      const at=new URL(page.url());
      need(at.origin===issuer && [new URL(authorization).pathname,realm+'/login-actions/authenticate'].includes(at.pathname));
      if(selector==='#username') await page.locator('#password').waitFor();
      await returningStep(page,actor.user,actor);
    }
  } else need(mode==='sso');
  const reply=await returned;
  need(reply.method()==='GET' && await live(ctx));
  return {state,code:checkCallback(reply.url(),callback,state)};
}
async function logoutIssuer(ctx,callback,authUrl,verify) {
  need(await live(ctx));
  const p=await ctx.newPage();
  const response=await p.goto(issuer+realm+'/protocol/openid-connect/logout?client_id='+human);
  need(response.ok() && new URL(p.url()).origin===issuer);
  await p.locator('#kc-logout').click();
  need(!await live(ctx));
  // Ask Bao for a fresh ordinary code request, never prompt=login or cookie clearing.
  const url=await authUrl(callback); checkAuthorization(url,callback);
  await p.goto(url); await p.locator('#username').waitFor(); await p.locator('#password').waitFor();
  need(new URL(p.url()).origin===issuer && !await live(ctx)); verify(); await p.close();
}
module.exports={launch,context,signIn,logoutIssuer,checkAuthorization,checkCallback,base};

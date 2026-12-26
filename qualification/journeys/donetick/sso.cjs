'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {credential,issuer:auth,gateway:gate,origin}=require('../../journey_core/browser.cjs');
const {login,returningLogin}=require('../../journey_core/gateway.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const app=origin('donetick');
let ownerSession;
async function enter(p,id){
  let authorize=false,callback=false;
  const watch=r=>{const u=new URL(r.url());
    if(u.origin===auth && u.pathname.endsWith('/protocol/openid-connect/auth') && u.searchParams.get('client_id')==='donetick'){
      assert.equal(u.searchParams.get('code_challenge_method'),'S256');assert.equal(u.searchParams.get('redirect_uri'),app+'/auth/oauth2');authorize=true;
    }
    if(u.origin===app && u.pathname==='/auth/oauth2' && u.searchParams.has('code'))callback=true;
  };
  p.on('request',watch);
  try {
    const [profile,exchange]=await Promise.all([
      p.waitForResponse(r=>new URL(r.url()).origin===app && new URL(r.url()).pathname==='/api/v1/users/profile' && r.status()===200),
      p.waitForResponse(r=>r.url()===app+'/api/v1/auth/oauth2/callback' && r.request().method()==='POST').then(r=>{
        if(r.status()!==200)throw new Error('response-'+r.status());return r;
      }),
      p.getByRole('button',{name:/site account/i}).click()
    ]);
    assert.equal(exchange.status(),200);assert(authorize&&callback);const user=(await profile.json()).res;
    assert.equal(user.username,id.user);assert(Number.isSafeInteger(user.id)&&user.id>0);return user.id;
  } finally {p.off('request',watch);}
}
async function actor(browser,role,at=()=>{},grant=null){
  const state={},actors=require('../../journey_core/fixtures.cjs').fixture('donetick');
  const principal=grant?grant[role]:credential(role,'issuer');
  if(actors.email&&role==='owner')assert.equal(principal.user,actors.owner);
  if(grant){
    assert.equal(grant.journey,'donetick.complete-task');assert(!process.env.PW_MAIL_PORT&&!process.env.PW_CA_FRESH);
    assert.equal(principal.user,{owner:'tasklead',reader:'taskdoer',outsider:'taskvisitor'}[role]);
  }
  const cold=await (grant?returningLogin(grant):login)(browser,app+'/login',role,false,state);
  at('native oauth exchange');const id=await enter(cold,principal);
  if(role!=='owner')return cold;
  // A genuine fresh context has no app storage or gateway cookie. Warm the
  // issuer using a different client, then require the same DoneTick account.
  at('owner warm issuer');
  await cold.context().close();const c=await browser.newContext({serviceWorkers:'block',viewport:{width:1500,height:960}});
  await c.route('**/*',r=>[app,auth,gate].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const warm=grant?{...state,submitted:false,otpSubmitted:false}:state;
  const account=await accountPage(c,principal,warm,false,
    actors.email ? {role,email:actors.email} : undefined);
  if(grant)assert.equal(account.subject,principal.subject);
  assert(!(await c.cookies(app)).some(x=>['_p0v3_edge','refresh_token'].includes(x.name)));
  const p=await c.newPage();p.setDefaultTimeout(supervision.limit(20000));let gateReturn=false;
  p.on('response',r=>{const u=new URL(r.url());if(u.origin===gate&&u.pathname==='/oauth2/callback'&&[302,303].includes(r.status()))gateReturn=true;});
  at('owner warm exchange');
  await p.goto(app+'/login');
  // Test the password entrance where a user would actually encounter it:
  // after the gateway has admitted the owner, before any DoneTick session.
  await p.getByRole('button',{name:/site account/i}).waitFor({state:'visible'});
  assert(gateReturn);
  at('password denial');
  await passwordDenial(p,at);
  at('owner warm exchange');
  assert.equal(await enter(p,principal),id);
  await p.waitForURL(u=>u.origin===app && !['/login','/auth/oauth2'].includes(u.pathname),
    {waitUntil:'domcontentloaded',timeout:supervision.limit(15000)});
  supervision.verified('authenticated');ownerSession={account,id};return p;
}
async function passwordDenial(p,at){
  const url=new URL(p.url());
  assert.equal(url.origin,app);assert.equal(url.pathname,'/login');
  const names=(await p.context().cookies(app)).map(cookie=>cookie.name);
  assert(names.includes('_p0v3_edge')&&!names.includes('refresh_token'));
  // One empty request. Only the pinned application refusal counts, not a
  // gateway denial, throttling or a replaced document. Never export the body.
  let result;
  try {
    result=await p.evaluate(async expected=>{
      if(location.origin!==expected || location.pathname!=='/login')throw Error('login document replaced');
      const response=await fetch('/api/v1/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},
        body:'{}',redirect:'manual'});
      const status=response.status;
      if(status!==403)return {status,native:false};
      const body=await response.json().catch(()=>null);
      return {status,native:body?.error==='Password authentication is disabled on this instance. Please sign in with SSO.'};
    },app);
  } catch(e) {
    at(/execution context was destroyed|cannot find context|login document replaced/i.test(e.message)?'password denial page replaced':'password denial request failed');
    throw Error('native password refusal not observed');
  }
  if(!result.native){
    const {status}=result;
    at(status===0?'password denial redirected':status===403?'password denial foreign':
      status===429?'password denial throttled':status===502?'password denial bad gateway':
      status>=500?'password denial server error':'password denial other response');
    throw Error('native password refusal not verified');
  }
}
async function finish(owner){
  const {account,id}=ownerSession,c=owner.context();
  await owner.goto(app+'/');
  const [signedOut]=await Promise.all([owner.waitForResponse(r=>r.url()===app+'/api/v1/auth/logout' && r.request().method()==='POST'),
    owner.getByRole('button',{name:/^logout$/i}).first().click()]);assert.equal(signedOut.status(),200);
  await owner.getByRole('button',{name:/site account/i}).waitFor();
  assert((await c.cookies(app)).some(x=>x.name==='_p0v3_edge'));
  await logout(account.page);await owner.goto(gate+'/oauth2/sign_out');
  assert(!(await c.cookies(app)).some(x=>x.name==='_p0v3_edge'));
  await owner.goto(app+'/');await owner.locator('#username').waitFor();assert.equal(new URL(owner.url()).origin,auth);
  supervision.verified('retired');
  return {issuerSubject:account.subject,applicationUser:id,warmCallback:true,passwordRefused:403,reprompt:true};
}
module.exports={actor,finish,passwordDenial};

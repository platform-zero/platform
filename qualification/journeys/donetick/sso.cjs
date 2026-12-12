'use strict';
const assert=require('node:assert/strict');
const {credential}=require('../seafile/browser.cjs');
const {login}=require('../prometheus/gateway.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const app='https://donetick.p0.home.arpa',auth='https://auth.p0.home.arpa',gate='https://keycloak-auth.p0.home.arpa';
let ownerSession;
async function enter(p,role){
  const id=credential(role,'issuer'); let authorize=false,callback=false;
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
async function actor(browser,role){
  const state={},separate=process.env.PW_CASE_ROSTER==='chore-circle-lead';
  if(separate&&role==='owner')assert.equal(credential(role,'issuer').user,'tasklead');
  const cold=await login(browser,app+'/login',role,false,state);const id=await enter(cold,role);
  if(role!=='owner')return cold;
  // A genuine fresh context has no app storage or gateway cookie. Warm the
  // issuer using a different client, then require the same DoneTick account.
  await cold.context().close();const c=await browser.newContext({serviceWorkers:'block',viewport:{width:1500,height:960}});
  await c.route('**/*',r=>[app,auth,gate].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const account=await accountPage(c,credential(role,'issuer'),state,false,
    separate ? {role,email:'tasklead@p0.home.arpa'} : undefined);
  assert(!(await c.cookies(app)).some(x=>['_p0v3_edge','refresh_token'].includes(x.name)));
  const p=await c.newPage();p.setDefaultTimeout(20000);let gateReturn=false;
  p.on('response',r=>{const u=new URL(r.url());if(u.origin===gate&&u.pathname==='/oauth2/callback'&&[302,303].includes(r.status()))gateReturn=true;});
  await p.goto(app+'/login');assert.equal(await enter(p,role),id);assert(gateReturn);
  // The pinned UI still paints a password form. Prove the serving backend
  // rejects the password endpoint, not merely that the test didn't use it.
  const status=await p.evaluate(async()=> (await fetch('/api/v1/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).status);
  assert.equal(status,403);ownerSession={account,id};return p;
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
  return {issuerSubject:account.subject,applicationUser:id,warmCallback:true,passwordRefused:403,reprompt:true};
}
module.exports={actor,finish};

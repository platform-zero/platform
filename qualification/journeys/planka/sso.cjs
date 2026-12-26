'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {credential,issuerStep,returningStep,origin:route,issuer}=require('../../journey_core/browser.cjs');
const {logout:issuerLogout}=require('../keycloak/web.cjs');
const origin=route('planka');
const path='/p0/board/callback',entry='/p0/board/sign-in';
const notice='Disposable browser test site.';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const states=new Map();let grant;
function returning(value){
 assert(!grant&&!states.size&&!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
 assert.equal(value.binding.journey,'planka.move-card');grant=value;
}
async function login(browser,role,{context,blocked=false,warm=false,checkpoint=()=>{},firstUse}={}){
 const c=context||await browser.newContext({serviceWorkers:'block',viewport:{width:1500,height:950},locale:'en-US'});
 if(!context)await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
 const p=await c.newPage();p.setDefaultTimeout(supervision.limit(14000));p.setDefaultNavigationTimeout(supervision.limit(45000));
 if(firstUse)assert(!grant&&!states.has(role)&&!warm&&!Object.keys(firstUse).length);
 if(grant)assert.equal(warm,states.has(role));
 const state=states.get(role)||firstUse||(grant?{...grant[role],singleLogin:true}:{});states.set(role,state);
 let pkce=false,post=0,callback=0,accepted=false;
 p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==issuer)return;
  if(u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='planka-web'&&q.get('redirect_uri')===origin+path&&q.get('code_challenge_method')==='S256'&&!!q.get('nonce')&&!!q.get('state');
  if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))post++;});
 p.on('response',r=>{const u=new URL(r.url());if(u.origin===origin&&u.pathname===path&&u.searchParams.has('code'))callback=r.status();});
 checkpoint('open board sign-in');
 await p.goto(origin);await p.getByRole('link',{name:'Sign in with Keycloak',exact:true}).click();
 for(let i=0;i<supervision.polls(160);i++){
  const here=new URL(p.url());
  if(here.origin===issuer){
   checkpoint('board issuer login');
   if(!grant)await issuerStep(p,role,credential(role,'issuer'),state,origin);
   else if(warm)assert(!await p.locator('#password,input[name=otp]').first().isVisible());
   else await returningStep(p,grant[role].user,state);
  }
  if(new URL(p.url()).href!==here.href)continue;
  if(here.origin===origin&&here.pathname===path){
   checkpoint('board callback');
   if(callback===403){
    const visible=await p.getByText('Board sign-in refused',{exact:true}).isVisible();
    if(!blocked)console.error('BOARD-CALLBACK',JSON.stringify({customRefusal:visible,pkce,cookiePresent:(await c.cookies(origin)).some(k=>k.name==='__Host-p0-planka-state')}));
    if(grant)assert(post===1&&state.submitted&&state.otpSubmitted);
    if(firstUse)assert(post===1&&state.password&&state.secret);
    assert(blocked&&pkce&&visible);return {p,c,callback};
   }
   if(await p.getByRole('heading',{name:'Board notice',exact:true}).isVisible()){
    checkpoint('accept board notice');
    assert(!grant&&!blocked&&!warm&&!accepted&&pkce);
    assert.equal((await p.locator('pre').textContent()).trim(),notice);
    const [response]=await Promise.all([p.waitForResponse(r=>new URL(r.url()).pathname==='/api/access-tokens/accept-terms'),p.getByRole('button',{name:'Continue',exact:true}).click()]);
    assert.equal(response.status(),200);accepted=true;await p.waitForURL(origin+'/');
   }
  }
  if(here.origin===origin&&here.pathname==='/'&&callback){
   checkpoint('observe board session');
   if(await p.evaluate(()=>document.cookie.split('; ').some(k=>k.startsWith('accessToken=')))){
    assert(!blocked&&pkce);
    if(warm){assert.equal(post,0);assert.equal(callback,302);}
    else if(grant){assert.equal(callback,302);assert(!accepted&&post===1&&state.submitted&&state.otpSubmitted);}
    else{assert(post===1);assert(accepted);}
    return {p,c,api:(url,body)=>api(p,url,body),callback,post};
   }
  }
  await sleep(250);
 }
 throw Error('board OIDC login incomplete');
}
async function api(p,url,body,method){return p.evaluate(async({url,body,method})=>{
 const token=document.cookie.split('; ').find(k=>k.startsWith('accessToken='))?.slice(12);
 const r=await fetch('/api'+url,{method:method||(body?'POST':'GET'),headers:{...(token?{Authorization:'Bearer '+decodeURIComponent(token)}:{}),...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined});
 const j=r.ok&&r.status!==204?await r.json():null;return {status:r.status,item:j?.item??null};
 },{url,body,method});}
async function appLogout(c,id,checkpoint){
 const p=c.p;
 // Leave the SPA for a read-only document on this same application origin.
 // Its socket handlers must not reload the document midway through the denial
 // probe. Keep the exact pre-logout bearer inside the page, not in the driver.
 const doc=await p.goto(origin+'/api/terms?language=en-US');
 assert.equal(doc.status(),200);assert.equal(new URL(p.url()).origin,origin);
 checkpoint('native board logout request');
 const outcome=await p.evaluate(async expected=>{
  const token=document.cookie.split('; ').find(k=>k.startsWith('accessToken='))?.slice(12);
  if(!token)return 'no-session';
  const headers={Authorization:'Bearer '+decodeURIComponent(token)};
  const request=(url,method='GET')=>fetch('/api'+url,{method,headers,cache:'no-store',redirect:'error'});
  const before=await request('/users/me');
  if(before.status!==200||(await before.json()).item?.id!==expected)return 'wrong-session';
  const ended=await request('/access-tokens/me','DELETE');
  if(![200,204].includes(ended.status))return 'not-ended';
  if(![401,403].includes((await request('/users/me')).status))return 'not-revoked';
  for(const key of ['accessToken','accessTokenVersion'])document.cookie=key+'=; Path=/; Secure; SameSite=Strict; Max-Age=0';
  return 'revoked';
 },id);
 if(outcome==='not-revoked')checkpoint('former board session denied');
 assert.equal(outcome,'revoked');
 checkpoint('native board caches cleared');
 assert(!(await c.c.cookies(origin)).some(k=>['accessToken','accessTokenVersion'].includes(k.name)));
 await p.close();
}
async function controls(b,editor,id,cardId,checkpoint=()=>{}){
 checkpoint('deny native login and stray callback');
 const native=await api(editor.p,'/access-tokens',{emailOrUsername:'boardeditor',password:'retired'});assert.equal(native.status,403);
 const bogus=await editor.c.newPage();assert.equal((await bogus.goto(origin+path)).status(),403);await bogus.close();
 checkpoint('deny unbound issuer subject');
 const excluded=await login(b,'nonmember',{blocked:true});assert.equal(excluded.callback,403);await excluded.c.close();
 checkpoint('end app session and retain issuer');
 await appLogout(editor,id,checkpoint);assert((await editor.c.cookies(issuer+'/realms/p0v3/account/')).some(c=>c.name==='KEYCLOAK_SESSION'));
 checkpoint('warm issuer reopens exact board card');
 const warm=await login(b,'member-a',{context:editor.c,warm:true});assert.equal((await api(warm.p,'/users/me')).item.id,id);
 assert.equal((await api(warm.p,'/cards/'+cardId)).item.id,cardId);
 checkpoint('issuer logout retains native card');
 const consolePage=await warm.c.newPage();consolePage.setDefaultTimeout(supervision.limit(14000));
 await consolePage.goto(issuer+'/realms/p0v3/account/');await issuerLogout(consolePage);
 assert.equal((await api(warm.p,'/cards/'+cardId)).item.id,cardId);
 await appLogout(warm,id,checkpoint);
 checkpoint('end native session and require issuer prompt');
 const next=await warm.c.newPage();await next.goto(origin+entry,{waitUntil:'domcontentloaded',timeout:supervision.limit(45000)});
 await next.locator('#password').waitFor({state:'visible',timeout:supervision.limit(30000)});assert.equal(new URL(next.url()).origin,issuer);
 return {pkce:true,unbound:excluded.callback,native:native.status,warm: warm.callback,passwordPosts:warm.post,separateLogout:true};
}
module.exports={login,controls,returning};

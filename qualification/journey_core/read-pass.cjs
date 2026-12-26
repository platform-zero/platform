'use strict';
const supervision=require('./progress.cjs');

const assert=require('node:assert/strict');
const {performance}=require('node:perf_hooks');
const {plan,cases,cookiePolicy}=require('./profiles.cjs');

const byOrigin=new Map(Object.entries(cases).map(([app,c])=>[
  plan('integrated-sso',c.read).origin,{policy:cookiePolicy(app),storage:app==='donetick'},
]));
// Keep only already-issued app state in RAM, not the issuer's own origin
// storage or fixture handoffs. Never serialize this to evidence.
function appState(state,origin){
  const host=new URL(origin).hostname;
  // DoneTick's HTML/assets require the gateway, while its detail API uses
  // the app's original browser storage. Do not copy the refresh-token cookie.
  const {policy,storage}=byOrigin.get(origin)??{};
  return {origins:policy&&!storage?[]:state.origins.filter(x=>x.origin===origin),cookies:state.cookies.filter(c=>{
    if(!policy)return c.domain===host&&c.name!=='_p0v3_edge';
    return c.domain===host.slice(host.indexOf('.'))&&c.name===policy.name&&
      c.secure===true&&c.httpOnly===true&&c.path==='/';
  })};
}
function admit(check,fixture,method,url,body){
  if((method==='GET'||method==='HEAD')&&body!=null)return false;
  const u=new URL(url);return u.origin===check.origin&&!u.username&&!u.password&&!u.hash&&check.effect==='read'&&
    cases[check.app].allow(fixture,method,u,body);
}
// Playwright's request route only sees the first hop of a redirect. Chromium
// also hides Set-Cookie from Fetch after processing it in the disposable jar.
// Observe raw header *names*, fence further requests, discard the jar and never
// transfer any replacement state back to the original grant.
async function guardResponses(context,page,stop=()=>{}){
  const cdp=await context.newCDPSession(page);
  let refused=false;
  function refuse(){
    if(refused)return;
    refused=true;stop();
    context.clearCookies().catch(()=>{}); // context is also destroyed in finally
  }
  const unsafe=name=>/^(set-cookie2?|refresh)$/i.test(name);
  cdp.on('Network.responseReceivedExtraInfo',event=>{
    if(Object.keys(event.headers).some(unsafe))refuse();
  });
  cdp.on('Fetch.requestPaused',({requestId,responseStatusCode:code,responseHeaders:headers=[]})=>{
    if((code>=300&&code<400)||headers.some(h=>unsafe(h.name)))refuse();
    const command=refused?cdp.send('Fetch.failRequest',{requestId,errorReason:'BlockedByClient'}):
      cdp.send('Fetch.continueRequest',{requestId});
    command.catch(refuse);
  });
  await cdp.send('Network.enable',{});
  await cdp.send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Response'}]});
  return ()=>assert(!refused,'redirect or changed session');
}
// Bind once, before the first returning context. Reopening a page cannot
// rebase either clock or adopt a replacement cookie from a previous page.
function cookieGuard(app,origin,state){
  const policy=cookiePolicy(app);
  assert(policy&&state.cookies.length===1,'missing app grant');
  assert.deepEqual(appState(state,origin),state,'foreign session');
  const issued=structuredClone(state.cookies[0]);
  assert(issued.name===policy.name&&issued.sameSite==='Lax'&&typeof issued.value==='string'&&
    issued.value.length>0&&issued.value.length<=4096,'unexpected app state');
  const issuedAt=Date.now()/1000;
  assert(Number.isFinite(issued.expires)&&issued.expires>issuedAt&&
    issued.expires<=issuedAt+policy.lifetime+5,'unexpected app expiry');
  const expiry=Math.floor(issued.expires)-policy.lifetime+policy.readSeconds;
  const stopAt=performance.now()+1000*(expiry-issuedAt);
  let last=issuedAt,ended=false;
  function closed(){
    const now=Date.now()/1000;
    if(now<last||now>=expiry||performance.now()>=stopAt)ended=true;
    last=now;return ended;
  }
  async function verify(context){
    // A URL-filtered read can hide a replacement scoped to another path.
    // Losing the jar or observing a mismatch permanently spends the grant.
    try{
      assert(!closed(),'app read window ended');
      const cookies=await context.cookies();
      assert.equal(cookies.length,1);
      const [cookie]=cookies;
      assert(cookie.value===issued.value&&cookie.name===issued.name&&cookie.domain===issued.domain&&
        cookie.path==='/'&&cookie.secure&&cookie.httpOnly&&cookie.sameSite===issued.sameSite&&
        Math.floor(cookie.expires)===Math.floor(issued.expires),'app state changed');
      assert(!closed(),'app read window ended');
    }catch(error){ended=true;throw error;}
  }
  return {closed,verify};
}
// Opaque, process-local capabilities. A handle can't be serialized, transferred
// to a different worker/browser or silently rebound to another site or action.
const grants=new WeakMap();
function bindRead(browser,profile,id,fixture,state){
  const check=plan(profile,id);
  assert.equal(check.effect,'read');assert.notEqual(profile,'live-repeat','live execution disabled');
  assert(!fixture.page,'close setup before binding');
  const resource=cases[check.app].validate(fixture);
  assert(state.cookies.length||state.origins.length,'no returning state');
  assert.deepEqual(appState(state,check.origin),state,'foreign session');
  const handle=Object.freeze({});
  if(check.app==='donetick')assert.equal(state.origins.length,1,'missing app storage');
  const guard=cookiePolicy(check.app,profile)?cookieGuard(check.app,check.origin,state):null;
  grants.set(handle,{browser,profile,id,origin:check.origin,fixture:structuredClone(resource),state:structuredClone(state),guard,remaining:2});
  return handle;
}
async function readPass(browser,profile,id,handle,mark=()=>{}){
  const check=plan(profile,id);
  assert.equal(check.effect,'read');assert.notEqual(profile,'live-repeat','live execution disabled');
  const grant=grants.get(handle);
  assert(grant&&grant.browser===browser&&grant.profile===profile&&grant.id===id&&grant.origin===check.origin,'missing or foreign read handle');
  // Consume the grant while in flight. Only a successful first observation
  // permits a second one; failed or concurrent calls cannot recover silently.
  grants.delete(handle);
  // Stop issuing requests before refresh, even mid-page. The same
  // issued cookie must survive; do not adopt a replacement on any response.
  const closed=()=>grant.guard?.closed()??false;
  if(closed())return 'expired';
  const {fixture,state}=grant;
  const c=await browser.newContext({serviceWorkers:'block',storageState:state,viewport:{width:1500,height:960}});
  try{
    const fence=new AbortController();
    await c.routeWebSocket('**/*',ws=>ws.close());
    const p=await c.newPage();p.setDefaultTimeout(supervision.limit(18000));p.setDefaultNavigationTimeout(supervision.limit(30000));
    await c.route('**/*',route=>{
      const r=route.request();
      try{
        const frame=r.frame();
        if(closed()||frame.page()!==p||frame.isDetached?.())fence.abort();
        if(!fence.signal.aborted&&admit(check,fixture,r.method(),r.url(),r.postData()))return route.continue();
      }catch{fence.abort();}
      return route.abort();
    });
    // Response interception is attached to this page only. Never let a
    // second page escape it, even if that page closes before verification.
    c.on('page',()=>fence.abort());
    p.on('crash',()=>fence.abort());
    p.on('close',()=>fence.abort());
    const unchanged=await guardResponses(c,p,()=>{fence.abort();mark('response-fenced');});
    if(grant.guard)await grant.guard.verify(c);
    const outcome=await cases[check.app].observe(p,check,fixture,mark);
    assert.equal(new URL(p.url()).origin,check.origin);
    if(grant.guard)await grant.guard.verify(c);
    unchanged();assert(!fence.signal.aborted&&!closed()&&c.pages().length===1&&c.pages()[0]===p,'read fenced');
    assert.equal(outcome,undefined);
  }finally{await c.close();}
  if(--grant.remaining)grants.set(handle,grant);
  return 'observed';
}
module.exports={readPass,bindRead,appState,admit,guardResponses};

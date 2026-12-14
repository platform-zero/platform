'use strict';
const assert=require('node:assert/strict');
const {plan,cases}=require('./profiles.cjs');

// Keep only already-issued app state in RAM, not the issuer's own origin
// storage or fixture handoffs. Never serialize this to evidence.
function appState(state,origin){
  const host=new URL(origin).hostname;
  return {origins:state.origins.filter(x=>x.origin===origin),cookies:state.cookies.filter(c=>{
    const parent=c.domain.replace(/^\./,'');return c.domain===host||(c.domain.startsWith('.')&&host.endsWith('.'+parent));
  })};
}
function admit(check,fixture,method,url,body){
  const u=new URL(url);return u.origin===check.origin&&!u.username&&!u.password&&check.effect==='read'&&
    cases[check.app].allow(fixture,method,u,body);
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
  grants.set(handle,{browser,profile,id,origin:check.origin,fixture:structuredClone(resource),state:structuredClone(state),remaining:2});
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
  const {fixture,state}=grant;
  const c=await browser.newContext({serviceWorkers:'block',storageState:state,viewport:{width:1500,height:960}});
  try{
    await c.routeWebSocket('**/*',ws=>ws.close());
    await c.route('**/*',route=>{
      const r=route.request();return admit(check,fixture,r.method(),r.url(),r.postData())?route.continue():route.abort();
    });
    const p=await c.newPage();p.setDefaultTimeout(18000);p.setDefaultNavigationTimeout(30000);
    await cases[check.app].observe(p,check,fixture,mark);assert.equal(new URL(p.url()).origin,check.origin);
  }finally{await c.close();}
  if(--grant.remaining)grants.set(handle,grant);
}
module.exports={readPass,bindRead,appState,admit};

'use strict';
// Called on the temporarily patched public helper by test_homeassistant_proposals.py.
// No browser/network. Exercise the registration and default of the actual fresh() wrapper.
const assert=require('node:assert/strict');
const {fresh,freshHome}=require(process.argv[2]);
const home='https://home.p0.home.arpa', issuer='https://auth.p0.home.arpa';
async function check(ha){
  let pageOrigin=home, defaultRule, exception, socketCalls=0, closed=0;
  const ws={close:()=>{closed++;}};
  const page={url:()=>pageOrigin+'/',on:()=>{},routeWebSocket:(pattern,h)=>{assert.equal(pattern,'wss://home.p0.home.arpa/api/websocket');exception=h;}};
  const ctx={setDefaultTimeout:()=>{},setDefaultNavigationTimeout:()=>{},cookies:async()=>[],
    routeWebSocket:(pattern,h)=>{assert.equal(pattern,'**/*');defaultRule=h;},newPage:async()=>page,pages:()=>[page],on:()=>{},route:()=>{},
    newCDPSession:async()=>({on:()=>{},send:async()=>({frameTree:{frame:{id:'main'}}})}),close:()=>{}};
  const browser={newContext:async opts=>{assert.equal(opts.ignoreHTTPSErrors,false);assert.equal(opts.serviceWorkers,'block');return ctx;}};
  const work=async()=>{defaultRule(ws);assert.equal(closed,1);
    if(ha){pageOrigin=issuer;exception(ws);assert.equal(socketCalls,0);assert.equal(closed,2);
      pageOrigin=home;exception(ws);assert.equal(socketCalls,1);}
    else assert.equal(exception,undefined);
  };
  if(ha) await freshHome(browser,()=>false,work,()=>{socketCalls++;});
  else await fresh(browser,[issuer],issuer,()=>false,work);
}
(async()=>{await check(false);await check(true);})().catch(()=>{process.exitCode=1;});

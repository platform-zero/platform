'use strict';
const supervision=require('./progress.cjs');

const assert=require('node:assert/strict');
const routes=require('./routes.cjs');
// Keep using the single, pinned scoped Playwright installation.
const {chromium}=require('playwright-core');
function resolverRules(hosts,port){
  assert(Number.isInteger(port)&&port>0&&port<65536);
  assert(hosts.length&&hosts.every(h=>/^[a-z0-9.-]+$/.test(h)));
  return hosts.map(h=>`MAP ${h} 127.0.0.1:${port}`).concat('MAP * ~NOTFOUND');
}
function networkArgs(hosts,env=process.env){
  const args=['--no-proxy-server','--disable-quic'];
  if(env.PW_ORDINARY_HAIRPIN!==undefined){
    assert(env.PW_ORDINARY_HAIRPIN==='1'&&env.PW_REAL_DOMAIN==='yes'&&env.PW_WEB_PORT==='443'&&env.PW_JOURNEY_SITE==='disposable');
    return args;
  }
  return [...args,'--host-resolver-rules='+resolverRules(hosts,Number(env.PW_WEB_PORT)).join(',')];
}
function launchHosts(hosts){
  return chromium.launch({timeout:supervision.limit(30000),executablePath:'/usr/bin/chromium',chromiumSandbox:true,args:networkArgs(hosts)}).then(browser=>{
    if(browser.isConnected())supervision.verified('launched');
    return browser;
  });
}
function launch(origin=routes.files,office=false){return launchHosts(routes.hostsFor(origin,office));}
function launchDoneTickStock(host){
  assert(/^donetick-native\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host));
  return launchHosts([host]);
}
// Retry the private forwarded transport only, never an authentication step.
async function connectPhoneTab(port){
  assert(Number.isInteger(port)&&port>0&&port<65536);
  const end=supervision.until(performance.now(),25000);
  while(performance.now()<end){
    try{return await chromium.connectOverCDP('http://127.0.0.1:'+port,
      {timeout:supervision.limit(Math.min(4000,Math.max(1,end-performance.now())))});}
    catch{await new Promise(resolve=>setTimeout(resolve,350));}
  }
  throw Error('private Custom Tab transport not ready');
}
module.exports={...routes,...require('./identity.cjs'),launch,launchDoneTickStock,connectPhoneTab,resolverRules,networkArgs};

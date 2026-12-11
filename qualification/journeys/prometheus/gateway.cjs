'use strict';
// Independent first-use issuer login; never infer group refusal from a redirect.
const assert=require('node:assert/strict');
const {credential,issuerStep}=require('../seafile/browser.cjs');
const issuer='https://auth.p0.home.arpa',gateway='https://keycloak-auth.p0.home.arpa';
async function login(browser,entry,role,excluded=false,state={}){
  const origin=new URL(entry).origin,context=await browser.newContext({serviceWorkers:'block',viewport:{width:1500,height:960}});
  // Disables HTTP cache too: the return journey must reopen real responses.
  await context.route('**/*',r=>[origin,issuer,gateway].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const p=await context.newPage();p.setDefaultTimeout(16000);p.setDefaultNavigationTimeout(45000);
  const id=credential(role,'issuer');let callback,returned;
  p.on('response',r=>{if(!r.request().isNavigationRequest())return;const u=new URL(r.url());
    if(u.origin===gateway&&u.pathname==='/oauth2/callback')callback=r.status();
    if(u.origin===origin&&callback)returned=r.status();});
  await p.goto(entry);
  for(let i=0;i<160;i++){
    if(state.password&&state.secret&&[302,303].includes(callback)){
      if(excluded&&returned===403)return p;
      if(!excluded&&returned===200&&new URL(p.url()).origin===origin)return p;
    }
    if(new URL(p.url()).origin===issuer){try{await issuerStep(p,role,id,state,origin);}catch(e){if(!excluded||!String(e).includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}}
    await p.waitForTimeout(200);
  }
  throw Error(`gateway decision incomplete (${callback}/${returned})`);
}
async function deniedNavigation(p,url){
  const reply=p.waitForResponse(r=>r.url()===url&&r.request().isNavigationRequest());
  try{await p.goto(url);}catch(e){if(!String(e).includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}
  assert.equal((await reply).status(),403);
}
module.exports={login,deniedNavigation};

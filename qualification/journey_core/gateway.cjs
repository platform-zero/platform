'use strict';
const supervision=require('./progress.cjs');

// Independent first-use issuer login; never infer group refusal from a redirect.
const assert=require('node:assert/strict');
const {credential,issuerStep,returningStep}=require('./identity.cjs');
const {issuer,gateway,origin:route}=require('./routes.cjs');
function readEntry(key,excluded=false){
  if(key==='erpnext.create-customer'&&!excluded)return route('erp')+'/login';
  if(key==='donetick.complete-task'&&!excluded)return route('donetick')+'/login';
  if(key==='crowdsec.decide-address')return route('decisions')+(excluded?'/?ip=198.51.100.82':'/');
  if(key==='kopia.verify-repository')return route('kopia')+'/';
  if(key==='keycloak.return-to-consumer')return route('prometheus')+'/query';
  if(key==='searxng.search-local')return route('websearch')+'/';
  assert(['prometheus.query-window','node-exporter.scrape-exporter'].includes(key));
  return route('prometheus')+(excluded||key==='prometheus.query-window'?'/query':'/targets');
}
async function login(browser,entry,role,excluded=false,state={}){
  return gatewayLogin(browser,entry,role,excluded,state,null);
}
function returningLogin(grant){
  assert(grant.owner?.secret&&grant.outsider?.secret);
  return (browser,entry,role,excluded=false,state={})=>gatewayLogin(browser,entry,role,excluded,state,grant);
}
async function gatewayLogin(browser,entry,role,excluded,state,grant){
  const origin=new URL(entry).origin,context=await browser.newContext({acceptDownloads:false,serviceWorkers:'block',viewport:{width:1500,height:960}});
  // Disables HTTP cache too: the return journey must reopen real responses.
  await context.route('**/*',r=>[origin,issuer,gateway].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const p=await context.newPage();p.setDefaultTimeout(supervision.limit(16000));p.setDefaultNavigationTimeout(supervision.limit(45000));
  let id;
  if(grant){
    assert.equal(entry,readEntry(grant.journey,excluded));
    if(grant.journey==='donetick.complete-task')assert(!excluded&&['owner','reader','outsider'].includes(role));
    else if(grant.journey==='erpnext.create-customer')assert(!excluded&&['owner','outsider'].includes(role));
    else assert.equal(role,excluded?'outsider':'owner');
    id=grant[role];
    Object.assign(state,{password:id.password,secret:id.secret,lastCode:id.lastCode,singleLogin:true});
  }else id=credential(role,'issuer');
  let callback,returned;
  p.on('response',r=>{if(!r.request().isNavigationRequest())return;const u=new URL(r.url());
    if(u.origin===gateway&&u.pathname==='/oauth2/callback')callback=r.status();
    if(u.origin===origin&&callback&&(origin!==route('websearch')||r.url()===entry))returned=r.status();});
  await p.goto(entry);
  for(let i=0;i<supervision.polls(160);i++){
    if(state.password&&state.secret&&[302,303].includes(callback)){
      if((excluded&&returned===403)||(!excluded&&returned===200&&new URL(p.url()).origin===origin)){
        if(grant)assert(state.submitted&&state.otpSubmitted,'returning authentication incomplete');
        return p;
      }
    }
    if(new URL(p.url()).origin===issuer){
      try{
        if(grant)await returningStep(p,id.user,state);
        else await issuerStep(p,role,id,state,origin);
      }catch(e){if(!excluded||!String(e).includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}
    }
    await p.waitForTimeout(200);
  }
  throw Error(`gateway decision incomplete (${callback}/${returned})`);
}
async function deniedNavigation(p,url){
  const reply=p.waitForResponse(r=>r.url()===url&&r.request().isNavigationRequest());
  try{await p.goto(url);}catch(e){if(!String(e).includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}
  assert.equal((await reply).status(),403);
}
async function finishRead(key,...pages){
  assert.equal(pages.length,2);
  const {clientLogout,issuerSession}=require('../journeys/keycloak/web.cjs');
  const entry=readEntry(key),app=new URL(entry).origin;
  assert.equal(new URL(pages[0].url()).origin,app);
  const scope='.'+new URL(gateway).hostname.split('.').slice(1).join('.');
  const edge=async c=>(await c.cookies()).filter(cookie=>cookie.name==='_p0v3_edge');
  const [owner,outsider]=pages.map(p=>p.context());
  assert.notEqual(owner,outsider);
  for(const c of [owner,outsider]){
    const cookies=await edge(c);
    assert.equal(cookies.length,1);
    const {domain,path,secure,httpOnly,sameSite}=cookies[0];
    assert.deepEqual({domain,path,secure,httpOnly,sameSite},
      {domain:scope,path:'/',secure:true,httpOnly:true,sameSite:'Lax'});
    assert((await c.cookies(app)).some(cookie=>cookie.name==='_p0v3_edge'));
    assert(!(await c.cookies(app.replace('https:','http:'))).some(cookie=>cookie.name==='_p0v3_edge'));
    await clientLogout(c,'p0v3-edge');
    const q=await c.newPage();q.setDefaultTimeout(supervision.limit(16000));
    try{
      await q.goto(gateway+'/oauth2/sign_out');
      assert.equal((await edge(c)).length,0);
      await q.goto(entry);
      await q.locator('#username').waitFor();
      assert.equal(new URL(q.url()).origin,issuer);
      assert(!(await issuerSession(c)));
      assert.equal((await edge(c)).length,0);
    }finally{await q.close();}
    if(c===owner)assert(await issuerSession(outsider));
  }
}
module.exports={login,deniedNavigation,returningLogin,finishRead,readEntry};

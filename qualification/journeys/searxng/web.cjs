'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,credential,issuerStep}=require('../seafile/browser.cjs');
const origin='https://websearch.p0.home.arpa', issuer='https://auth.p0.home.arpa';
const expected=[['Otter astronomy','https://example.invalid/fixture/stars'],['Otter habitat','https://example.invalid/fixture/otter']];
let stage='start';
async function session(browser,role){
  const ctx=await browser.newContext({acceptDownloads:false,serviceWorkers:'block'});
  const page=await ctx.newPage();page.setDefaultTimeout(15000);
  const who=credential(role,'issuer'), enrollment={}; let returned,callback,visitedIssuer=false;
  page.on('response',r=>{
    if(!r.request().isNavigationRequest())return;
    const u=new URL(r.url());
    if(u.origin==='https://keycloak-auth.p0.home.arpa'&&u.pathname==='/oauth2/callback')callback=r.status();
    if(r.url()===origin+'/')returned=r.status();
  });
  await page.goto(origin);
  for(let i=0;i<140;i++){
    const host=new URL(page.url()).origin;
    if(visitedIssuer && enrollment.password && enrollment.secret && [302,303].includes(callback)){
      // Bodyless 403s can commit Chromium's own error document, not the site origin.
      if(role==='outsider' && returned===403) return page;
      if(role==='reader' && host===origin && returned===200 && await page.locator('form input[name=q]').first().isVisible())return page;
    }
    if(host===issuer){
      visitedIssuer=true;
      try{await issuerStep(page,role,who,enrollment,origin);}catch(e){if(role!=='outsider'||!String(e).includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}
    }
    await page.waitForTimeout(200);
  }
  throw Error(`admission incomplete: ${new URL(page.url()).hostname}, callback=${callback}, app=${returned}`);
}
async function query(page,term){
  const field=page.locator('form input[name=q]:visible'); await field.fill(term);
  const next=page.waitForResponse(r=>new URL(r.url()).origin===origin&&new URL(r.url()).pathname==='/search'&&r.request().method()==='POST'&&r.request().isNavigationRequest());
  await field.press('Enter');const reply=await next;assert.equal(reply.status(),200);
  await page.waitForLoadState('domcontentloaded');assert.equal(await page.locator('input[name=q]:visible').inputValue(),term);
}
async function run(){
  const started=performance.now(),b=await launch(origin);
  try{
    stage='reader first sign-in';const reader=await session(b,'reader');
    stage='private corpus';await query(reader,'otter');
    const hits=reader.locator('article.result h3 a');await hits.first().waitFor();
    const rows=await hits.evaluateAll(as=>as.map(a=>[a.textContent.trim(),a.getAttribute('href')]).sort((a,b)=>a[0].localeCompare(b[0])));
    assert.deepEqual(rows,expected); // read, do not visit the reserved destinations
    stage='no match';await query(reader,'unmatched'+randomBytes(9).toString('hex'));
    await reader.getByText(/no results|we didn.t find any results/i).first().waitFor();assert.equal(await hits.count(),0);
    // Native format policy is supplemental, not a substitute for the two UI searches.
    stage='unsupported export';const csv=await reader.evaluate(async()=>{const r=await fetch('/search',{method:'POST',body:new URLSearchParams({q:'otter',format:'csv'})});return r.status;});assert([400,403].includes(csv));
    stage='excluded first sign-in';const visitor=await session(b,'outsider');
    stage='excluded query';const url=origin+'/search?q=otter';
    const denied=visitor.waitForResponse(r=>r.url()===url&&r.request().isNavigationRequest());
    try{await visitor.goto(url);}catch(e){if(!String(e).includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}
    assert.equal((await denied).status(),403);assert.equal(await visitor.locator('article.result').count(),0);
    console.log(JSON.stringify({journey:'searxng-offline-search',matches:rows,noMatch:0,csv,excluded:403,seconds:+((performance.now()-started)/1000).toFixed(1)}));
  }finally{await b.close();}
}
run().catch(e=>{const info=e.message.startsWith('admission incomplete:')?e.message:e.name+' '+(String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');console.error('SearXNG failed:',stage,info);process.exitCode=1;});

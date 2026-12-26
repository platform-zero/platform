'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {credential,issuerStep,origin:route,issuer,gateway}=require('../../journey_core/browser.cjs');
const origin=route('websearch');

async function session(browser,role,viewport,enrollment={}){
  assert(['reader','outsider'].includes(role));
  const ctx=await browser.newContext({acceptDownloads:false,serviceWorkers:'block',viewport});
  const page=await ctx.newPage();page.setDefaultTimeout(supervision.limit(15000));
  const who=credential(role,'issuer'); let returned,callback,visitedIssuer=false;
  page.on('response',r=>{
    if(!r.request().isNavigationRequest())return;
    const u=new URL(r.url());
    if(u.origin===gateway&&u.pathname==='/oauth2/callback')callback=r.status();
    if(r.url()===origin+'/')returned=r.status();
  });
  await page.goto(origin);
  for(let i=0;i<supervision.polls(140);i++){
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

async function deniedQuery(visitor,term){
  const url=origin+'/search?q='+encodeURIComponent(term);
  const denied=visitor.waitForResponse(r=>r.url()===url&&r.request().isNavigationRequest());
  try{await visitor.goto(url);}catch(e){if(!String(e).includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}
  assert.equal((await denied).status(),403);
  assert.equal(await visitor.locator('article.result').count(),0);
}
module.exports={session,deniedQuery,origin};

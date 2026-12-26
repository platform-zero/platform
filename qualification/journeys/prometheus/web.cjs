'use strict';
const assert=require('node:assert/strict');
const {launch,origin}=require('../../journey_core/browser.cjs');
const {deniedNavigation,login}=require('../../journey_core/gateway.cjs');
const {expression,readWindow}=require('./readback.cjs');

const site=origin('prometheus');
const entry=site+'/query';

// The same historical minute must be observable twice. Leave the newest
// scrape out of the cut so that a scrape still being committed cannot join it.
async function firstWindow(browser,signIn,mark,step=(_,fn)=>fn()){
  const page=await signIn(browser,entry,'owner');
  const end=Math.floor(Date.now()/1000)-10;
  const first=await step('query',()=>readWindow(page,site,end,undefined,stage=>mark('query-'+stage)));
  return {page,end,first};
}

async function prepareReadback(browser,requested,mark){
  assert.equal(requested,site);
  return firstWindow(browser,login,mark);
}

async function run(signIn=login,finish,mark=()=>{},flow=null){
  const step=(name,fn)=>flow?flow.op(flow.pass+'-'+name,fn):fn();
  const browser=await launch(site);
  try{
    const {page,end,first}=await firstWindow(browser,signIn,mark,step);
    const context=page.context();
    await page.close();
    mark('reopen');
    const revisit=await context.newPage();
    const navigation=await revisit.goto(entry,{waitUntil:'domcontentloaded'});
    assert.equal(navigation.status(),200);
    assert.equal(navigation.url(),entry);
    await step('reopen',()=>readWindow(revisit,site,end,first,stage=>mark('reopen-'+stage)));
    await require('../../journey_core/review.cjs')(revisit,site);

    // The gateway must deny both the document and this exact PromQL query.
    // A redirect, a failed login or a different denied API is not a witness.
    const outsider=await signIn(browser,entry,'outsider',true);
    assert.notEqual(outsider.context(),context);
    mark('denial');
    const query=new URL('/api/v1/query',site);
    query.searchParams.set('query',expression(end));
    await step('denied',()=>deniedNavigation(outsider,query.href));
    if(finish)await finish(revisit,outsider);
  }finally{await browser.close();}
}
module.exports={prepareReadback,run};
if(require.main===module)run().catch(()=>{process.exitCode=1;});

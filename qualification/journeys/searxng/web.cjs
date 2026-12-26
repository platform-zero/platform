'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch}=require('../../journey_core/browser.cjs');
const {origin,session,deniedQuery}=require('./access.cjs');
const {term,hits:expected}=require('../../journey_core/fixtures.cjs').fixture('searxng');
assert(/^[a-z]+$/.test(term)&&expected.length>0);
let stage='start';
const {readSearch}=require('./readback.cjs');
async function run(signIn=session,finish){
  const started=performance.now(),b=await launch(origin);
  try{
    const step=require('../../journey_core/progress.cjs').journey('searxng.search-local');
    stage='reader sign-in';const reader=await step('reader',()=>signIn(b,'reader'));
    assert.equal(new URL(reader.url()).origin,origin);
    await reader.locator('form input[name=q]').first().waitFor({state:'visible'});
    stage='private corpus';const rows=await step('search',()=>readSearch(reader,term,expected));
    await require('../../journey_core/review.cjs')(reader,origin);
    stage='no match';await step('empty',()=>readSearch(reader,'unmatched'+randomBytes(9).toString('hex'),[]));
    // Native format policy is supplemental, not a substitute for the two UI searches.
    stage='unsupported export';const csv=await reader.evaluate(async q=>{const r=await fetch('/search',{method:'POST',body:new URLSearchParams({q,format:'csv'})});return r.status;},term);assert([400,403].includes(csv));
    stage='excluded sign-in';const visitor=await signIn(b,'outsider');
    stage='excluded query';await step('denial',()=>deniedQuery(visitor,term));step.finish();
    if(finish)await finish(reader,visitor);
    console.log(JSON.stringify({journey:'searxng-offline-search',matches:rows,noMatch:0,csv,excluded:403,seconds:+((performance.now()-started)/1000).toFixed(1)}));
  }finally{await b.close();}
}
module.exports={run};
if(require.main===module)run().catch(e=>{const info=e.message.startsWith('admission incomplete:')?e.message:e.name+' '+(String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');console.error('SearXNG failed:',stage,info);process.exitCode=1;});

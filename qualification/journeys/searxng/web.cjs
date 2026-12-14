'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch}=require('../../journey_core/browser.cjs');
const {origin,session,deniedQuery}=require('./access.cjs');
const {term,hits:expected}=require('../../journey_core/fixtures.cjs').fixture('searxng');
assert(/^[a-z]+$/.test(term)&&expected.length>0);
let stage='start';
const {readSearch}=require('./readback.cjs');
async function run(){
  const started=performance.now(),b=await launch(origin);
  try{
    stage='reader first sign-in';const reader=await session(b,'reader');
    stage='private corpus';const rows=await readSearch(reader,term,expected);
    await require('../../journey_core/review.cjs')(reader,origin);
    stage='no match';await readSearch(reader,'unmatched'+randomBytes(9).toString('hex'),[]);
    // Native format policy is supplemental, not a substitute for the two UI searches.
    stage='unsupported export';const csv=await reader.evaluate(async q=>{const r=await fetch('/search',{method:'POST',body:new URLSearchParams({q,format:'csv'})});return r.status;},term);assert([400,403].includes(csv));
    stage='excluded first sign-in';const visitor=await session(b,'outsider');
    stage='excluded query';await deniedQuery(visitor,term);
    console.log(JSON.stringify({journey:'searxng-offline-search',matches:rows,noMatch:0,csv,excluded:403,seconds:+((performance.now()-started)/1000).toFixed(1)}));
  }finally{await b.close();}
}
run().catch(e=>{const info=e.message.startsWith('admission incomplete:')?e.message:e.name+' '+(String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');console.error('SearXNG failed:',stage,info);process.exitCode=1;});

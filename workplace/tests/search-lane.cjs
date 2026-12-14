'use strict';
const assert=require('node:assert/strict');
const {launch}=require('../../qualification/journey_core/browser.cjs');
const {origin,session}=require('../../qualification/journeys/searxng/access.cjs');
const {formSearch,reviewResults,viewport}=require('../../qualification/journeys/searxng/real-web.cjs');
const {term,jsonResults}=require('../../qualification/journeys/searxng/real-results.cjs');
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');
  assert.equal(origin,'https://websearch.p0.home.arpa');assert.equal(term,'Debian documentation');
  if(process.argv[2]==='results'){
    const {body,before,after}=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
    console.log(JSON.stringify({native:jsonResults(body,before,after)}));return;
  }
  assert.equal(process.argv[2],'reader');
  const browser=await launch(origin);
  try{
    const page=await session(browser,'reader',viewport);
    const witness=await formSearch(page);
    await reviewResults(page,witness);
    console.log(JSON.stringify({browser:witness.html}));
  }finally{await browser.close();}
}
main().catch(e=>{console.error('Paired search witness failed',e.name);process.exitCode=1;});

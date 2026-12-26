'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert = require('node:assert/strict');
const {launch} = require('../../journey_core/browser.cjs');
const {login, deniedNavigation} = require('../../journey_core/gateway.cjs');
const {build,origin,expr,findTarget,execute}=require('./readback.cjs');
const defaults=['1.12.1','6044da783597cc3b57aef7580ddcdcff58a4ee99'];
let stage = 'launch';
async function run(signIn=login,finish,_mark,flow=null) {
  const step=(name,fn)=>flow?flow.op(flow.pass+'-'+name,fn):fn();
  const [version,revision]=build(process.argv.length>2 ? process.argv.slice(2) : defaults);
  const browser = await launch(origin);
  try {
    stage='sign in at Targets'; const p=await signIn(browser,origin+'/targets','owner');
    stage='find active endpoint'; await findTarget(p);
    stage='read exporter build'; await p.goto(origin+'/query');
    await p.getByRole('tab',{name:'Table',exact:true}).click();
    await p.locator('.cm-content[contenteditable=true]').fill(expr);
    const first=await step('query',()=>execute(p,version,revision));
    // A range selector returns the original sample timestamps. A later evaluation
    // timestamp, or two points already in the first table, is not a new scrape.
    stage='observe a new scrape'; let next;
    const deadline=supervision.until(Date.now(),45000);
    const probe=async()=>{await p.waitForTimeout(3000);return execute(p,version,revision);};
    const pending=row=>{
      assert.deepEqual(row.metric,first.metric);
      assert(row.latest>=first.latest,'regressed scrape');
      if(row.latest>first.at)return false;
      assert(Date.now()<deadline,'no scrape after first observation');return true;
    };
    if(flow)next=await flow.op.read(flow.pass+'-scrape',probe,pending,async()=>{});
    else do{next=await probe();}while(pending(next));
    assert(next.latest > first.latest && next.latest > first.at, 'no scrape after first observation');
    await require('../../journey_core/review.cjs')(p,origin);
    stage='signed-in non-operator denied'; const other=await signIn(browser,origin+'/query','outsider',true);
    await step('denied',()=>deniedNavigation(other,next.url));
    if(finish)await finish(p,other);
    console.log(JSON.stringify({journey:'node-exporter-build-and-freshness',instance:'node-exporter:9100',version,revision,
      firstScrape:first.latest,firstEvaluation:first.at,newScrape:next.latest,excluded:403}));
  } finally { await browser.close(); }
}
module.exports={build,findTarget,execute,expr,origin,run};
if(require.main===module)run().catch(e=>{
  console.error('node-exporter failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');
  process.exitCode=1;
});

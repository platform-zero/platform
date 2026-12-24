'use strict';
const assert=require('node:assert/strict');
const net=require('node:net');
const {createInterface}=require('node:readline');
const {disposablePlans}=require('./profiles.cjs');
const {appState,bindRead,readPass}=require('./read-pass.cjs');

async function returningHandle(b,profile,setup,read,fixture){
  const state=appState(await fixture.page.context().storageState({indexedDB:true}),setup.origin);
  delete fixture.page;
  // No live setup page or browser context can submit, refresh, or enroll in
  // the background while the two read passes run. All returning state is RAM-only.
  for(const c of b.contexts())await c.close();
  delete process.env.PW_SITE;
  delete process.env.PW_MAIL_PORT;
  delete process.env.PW_CASE_ROSTER;
  return bindRead(b,profile,read.id,fixture,state);
}

async function directAssignment(browser,fixture){
  assert.equal(process.env.PW_CA_FRESH,'1');
  const profile='small-direct';
  const [setup,read]=disposablePlans(profile,'donetick');
  const handle=await returningHandle(browser,profile,setup,read,fixture);
  for(let pass=1;pass<=2;pass++){
    assert.equal(await readPass(browser,profile,read.id,handle,()=>{}),'observed');
  }
}
module.exports={directAssignment};

async function main(profile,app,fd){
  assert(Number.isInteger(fd)&&fd>2);
  const wire=new net.Socket({fd});const lines=createInterface({input:wire})[Symbol.asyncIterator]();
  let stage='plan',b,step='start';
  const mark=label=>{step=label;};
  try{
    const [setup,read]=disposablePlans(profile,app); // before any browser/credential access
    stage='prepare';const {launch}=require('../journey_core/browser.cjs');
    b=await launch(setup.origin);
    const pilot=require(`../journeys/${app}/pilot.cjs`);
    const fixture=await pilot.prepare(b,setup,mark);
    mark('state');
    const handle=await returningHandle(b,profile,setup,read,fixture);
    wire.write('prepared\n');stage='read';
    for(const n of [1,2]){
      assert.equal((await lines.next()).value,`read ${n}`);
      mark('context');assert.equal(await readPass(b,profile,read.id,handle,mark),'observed');
      wire.write(`observed ${n}\n`);
    }
    stage='stop';assert.equal((await lines.next()).value,'stop');await b.close();b=null;
    await new Promise(resolve=>wire.end('stopped\n',resolve));
  }catch(e){
    const category=e.name==='TimeoutError'?'timeout':e.name==='AssertionError'?'assertion':'other';
    await new Promise(resolve=>wire.end(`failed-${stage} ${step} ${category}\n`,resolve));
    throw e; // the entry point sets a nonzero exit without logging browser details
  }finally{wire.destroy();if(b)await b.close();}
}
if(require.main===module)main(process.argv[2],process.argv[3],Number(process.argv[4])).catch(()=>{process.exitCode=1;});

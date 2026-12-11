'use strict';
const assert=require('node:assert/strict');
const {launch}=require('../seafile/browser.cjs'),{login,deniedNavigation}=require('./gateway.cjs');
const origin='https://prometheus.p0.home.arpa',name='process_cpu_seconds_total',labels={__name__:name,instance:'prometheus:9090',job:'prometheus'};
let stage='start';
async function sample(page,expr){
  await page.getByRole('tab',{name:'Table',exact:true}).click();
  await page.locator('.cm-content[contenteditable=true]').fill(expr);
  const resp=page.waitForResponse(r=>new URL(r.url()).origin===origin&&new URL(r.url()).pathname==='/api/v1/query');
  await page.getByRole('button',{name:'Execute',exact:true}).click();const reply=await resp;assert.equal(reply.status(),200);
  const {data,status}=await reply.json();assert.equal(status,'success');assert.equal(data.resultType,'matrix');assert.equal(data.result.length,1);
  const [r]=data.result;assert.deepEqual(r.metric,labels);assert(r.values.length>0);
  const row=page.getByRole('row').filter({hasText:name});await row.waitFor();
  const cells=row.getByRole('cell'),series=await cells.nth(0).innerText();for(const s of [name,'prometheus:9090','job','instance'])assert(series.includes(s));
  const visible=(await cells.nth(1).innerText()).split('\n').map(s=>s.trim()).filter(Boolean);
  assert.deepEqual(visible,r.values.map(([t,v])=>`${v} @ ${t}`));return r.values;
}
async function run(){const b=await launch(origin);try{
  stage='operator sign-in';const p=await login(b,origin+'/query','owner');
  stage='original table';const end=Math.floor(Date.now()/1000)-1,expr=`${name}{job="prometheus",instance="prometheus:9090"}[1m] @ ${end}`;
  const first=await sample(p,expr);for(const [t,v] of first)assert(t>end-60&&t<=end&&Number.isFinite(+v)&&+v>=0);
  stage='new query page';const repeat=await p.context().newPage();await repeat.goto(origin+'/query');assert.deepEqual(await sample(repeat,expr),first);
  stage='excluded operator';const outsider=await login(b,origin+'/query','outsider',true);
  await deniedNavigation(outsider,origin+'/api/v1/query?'+new URLSearchParams({query:expr}));
  console.log(JSON.stringify({journey:'prometheus-historical-table',labels,rangeEnd:end,samples:first.length,reopened:first.at(-1),excluded:403}));
}finally{await b.close();}}
run().catch(e=>{console.error('Prometheus failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

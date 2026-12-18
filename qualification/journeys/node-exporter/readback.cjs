'use strict';
const assert=require('node:assert/strict');
const {origin:route}=require('../../journey_core/routes.cjs');
const {matrix,visibleMatrix}=require('../prometheus/readback.cjs');
const origin=route('prometheus');
const job='node-exporter', instance='node-exporter:9100';
const endpoint=`http://${instance}/metrics`; // Displayed in Targets. Never followed by the browser.
const name='node_exporter_build_info';
const expr=`${name}{job="${job}",instance="${instance}"}[1m]`;
function build(expected){
  assert(expected.length===2 && /^\d+\.\d+\.\d+$/.test(expected[0]) && /^[0-9a-f]{40}$/.test(expected[1]));
  return expected;
}
function apiResponse(path,param,value){
  return response=>{
    const u=new URL(response.url());
    return u.origin===origin && u.pathname==='/api/v1/'+path && u.searchParams.get(param)===value;
  };
}
async function findTarget(p){
  await p.getByPlaceholder('Select scrape pool').click();
  const [response]=await Promise.all([
    p.waitForResponse(apiResponse('targets','scrapePool',job)),
    p.getByRole('option',{name:job,exact:true}).click(),
  ]);
  assert.equal(response.status(),200);
  const {status,data}=await response.json();
  assert.equal(status,'success');assert.equal(data.activeTargets.length,1);
  const [target]=data.activeTargets;
  assert.equal(target.scrapePool,job);assert.equal(target.labels.instance,instance);
  assert.equal(target.labels.job,job);assert.equal(target.scrapeUrl,endpoint);
  assert.equal(target.health,'up');assert.equal(target.lastError,'');
  const row=p.getByRole('row').filter({has:p.getByRole('link',{name:endpoint,exact:true})});
  await row.getByText(/^up$/i).waitFor();
}
async function execute(p,version,revision){
  const [response]=await Promise.all([
    p.waitForResponse(apiResponse('query','query',expr)),
    p.getByRole('button',{name:'Execute',exact:true}).click(),
  ]);
  const {metric,values}=await matrix(response);
  const at=Number(new URL(response.url()).searchParams.get('time'));
  for(const [key,value] of Object.entries({__name__:name,job,instance,version,revision}))assert.equal(metric[key],value);
  assert(values.length>0);
  let latest=-Infinity;
  for(const [t,v] of values){
    assert(Number.isFinite(t)&&t>latest&&t>at-60&&t<=at);
    assert.equal(v,'1');latest=t;
  }
  const labels=Object.entries({job,instance,version,revision}).map(([key,val])=>`${key}="${val}"`);
  await visibleMatrix(p,name,values,labels,{latest});
  return {at,latest,metric,url:response.url()};
}
module.exports={build,origin,expr,execute,findTarget};

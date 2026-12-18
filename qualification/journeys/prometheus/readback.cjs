'use strict';
const assert=require('node:assert/strict');
const name='process_cpu_seconds_total',labels=Object.freeze({__name__:name,instance:'prometheus:9090',job:'prometheus'});
function expression(end){
  assert(Number.isSafeInteger(end)&&end>0);return `${name}{job="prometheus",instance="prometheus:9090"}[1m] @ ${end}`;
}
// The reviewed UI supplies evaluation time and optional statistics. Refuse
// additional parameters and duplicate keys even when the expression matches.
function queryAllowed(params,expr){
  if(params.get('query')!==expr||new Set(params.keys()).size!==params.size)return false;
  for(const [key,value] of params){
    if(key==='query')continue;
    if(key==='time'&&/^\d{10}(?:\.\d{1,9})?$/.test(value))continue;
    if(key==='stats'&&value==='true')continue;
    return false;
  }
  return true;
}
// Pure matrix shape and UI equality shared with the exporter. The owner
// decides whether it needs historical equality or a strictly newer scrape.
async function matrix(reply){
  assert.equal(reply.status(),200);
  const {data,status}=await reply.json();
  assert.equal(status,'success');assert.equal(data.resultType,'matrix');assert.equal(data.result.length,1);
  const [result]=data.result;assert(Array.isArray(result.values)&&result.values.length>0);
  return result;
}
async function visibleMatrix(page,metric,values,requiredText,{latest}={}){
  const row=page.getByRole('row').filter({hasText:metric});
  const cells=row.getByRole('cell');
  if(latest!==undefined)await cells.nth(1).getByText(`@ ${latest}`,{exact:true}).waitFor();
  else await row.waitFor();
  const series=await cells.nth(0).innerText();
  for(const text of requiredText)assert(series.includes(text));
  const visible=(await cells.nth(1).innerText()).split('\n').map(s=>s.trim()).filter(Boolean);
  assert.deepEqual(visible,values.map(([t,v])=>`${v} @ ${t}`));
}
async function readWindow(page,origin,end,expected){
  const expr=expression(end);
  await page.getByRole('tab',{name:'Table',exact:true}).click();
  await page.locator('.cm-content[contenteditable=true]').fill(expr);
  const resp=page.waitForResponse(r=>new URL(r.url()).origin===origin&&new URL(r.url()).pathname==='/api/v1/query');
  await page.getByRole('button',{name:'Execute',exact:true}).click();
  const r=await matrix(await resp);assert.deepEqual(r.metric,labels);
  for(const [t,v] of r.values)assert(t>end-60&&t<=end&&Number.isFinite(+v)&&+v>=0);
  await visibleMatrix(page,name,r.values,[name,'prometheus:9090','job','instance']);
  if(expected!==undefined)assert.deepEqual(r.values,expected);return r.values;
}
module.exports={expression,labels,readWindow,matrix,visibleMatrix,queryAllowed};

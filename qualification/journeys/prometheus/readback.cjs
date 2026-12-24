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
function matches(request,origin,expr){
  const url=new URL(request.url());
  if(url.origin!==origin||url.pathname!=='/api/v1/query'||request.redirectedFrom())return false;
  if(request.method()==='GET')return queryAllowed(url.searchParams,expr);
  if(request.method()!=='POST'||url.search)return false;
  return queryAllowed(new URLSearchParams(request.postData()),expr);
}
function samples(result,end){
  assert.deepEqual(result.metric,labels);
  let previous=end-60;
  for(const pair of result.values){
    assert(Array.isArray(pair)&&pair.length===2);
    const [timestamp,value]=pair;
    assert(Number.isFinite(timestamp)&&timestamp>previous&&timestamp<=end);
    assert(typeof value==='string'&&value.trim()&&Number.isFinite(Number(value))&&Number(value)>=0);
    previous=timestamp;
  }
  return result.values;
}
async function readWindow(page,origin,end,expected,mark=()=>{}){
  const expr=expression(end);
  mark('editor');
  const table=page.getByRole('tab',{name:'Table',exact:true});
  await table.click();
  const editor=page.locator('.cm-content[contenteditable=true]');
  await editor.click();
  await editor.press('Control+a');
  await page.keyboard.insertText(expr);
  assert.equal((await editor.innerText()).trim(),expr);

  // Bind to the request initiated in this page, not the next response on
  // the same endpoint (including any earlier query restored by the UI).
  mark('request');
  const [request]=await Promise.all([
    page.waitForRequest(r=>matches(r,origin,expr)),
    page.getByRole('button',{name:'Execute',exact:true}).click(),
  ]);
  const values=samples(await matrix(await request.response()),end);
  if(expected!==undefined)assert.deepEqual(values,expected);
  mark('table');
  const row=page.getByRole('row').filter({hasText:name});
  await row.waitFor({state:'visible'});
  const cells=row.getByRole('cell');
  const series=(await cells.nth(0).innerText()).replace(/\s+/g,'');
  assert([`${name}{instance="${labels.instance}",job="${labels.job}"}`,
          `${name}{job="${labels.job}",instance="${labels.instance}"}`].includes(series));
  const displayed=(await cells.nth(1).innerText()).split('\n').map(s=>s.trim()).filter(Boolean);
  assert.deepEqual(displayed,values.map(([t,v])=>`${v} @ ${t}`));
  return values;
}
module.exports={expression,labels,readWindow,matrix,visibleMatrix,queryAllowed,matches,samples};

'use strict';
const assert=require('node:assert/strict');
const origin=require('../../journey_core/routes.cjs').origin('grafana');
const ds=Object.freeze({uid:'p0-prometheus',type:'prometheus'});
const expr='process_cpu_seconds_total{instance="prometheus:9090",job="prometheus"}';
function resourcePath(uid){
  assert(/^[a-zA-Z0-9_-]{1,40}$/.test(uid));
  return '/apis/dashboard.grafana.app/v1beta1/namespaces/default/dashboards/'+uid;
}
function hasSelfScrape(frame){
  const {fields}=frame.schema,{values}=frame.data;
  return fields.some((field,i)=>field.type==='number'&&field.labels?.instance==='prometheus:9090'&&
    field.labels?.job==='prometheus'&&values[i].some(Number.isFinite)) ||
    fields.some((field,i)=>field.name==='instance'&&values[i].some((v,j)=>v==='prometheus:9090'&&
      fields.some((s,k)=>s.name==='job'&&values[k][j]==='prometheus')&&
      fields.some((s,k)=>s.type==='number'&&Number.isFinite(values[k][j]))));
}
async function readDashboard(viewer,{uid,title,ds,expr},mark){
  assert(/^scrapes-[a-f0-9]{12}$/.test(uid));
  return readSaved(viewer,{uid,title,ds,expr},mark);
}
async function readSaved(viewer,{uid,title,ds,expr},mark){
  const resource=resourcePath(uid);
  await viewer.goto(origin+'/dashboards');
  const entry=viewer.getByRole('link',{name:title,exact:true});await entry.waitFor();
  const q=viewer.waitForResponse(r=>new URL(r.url()).origin===origin&&new URL(r.url()).pathname==='/api/ds/query'&&
    r.request().method()==='POST'&&r.request().postData()?.includes(expr.split('{')[0]));
  const [result]=await Promise.all([q,entry.click()]);
  assert.equal(result.status(),200);
  const series=(await result.json()).results.A;
  assert(series&&!series.error&&Array.isArray(series.frames));
  const {frames}=series;
  mark('read visible series');
  await viewer.getByText('Self-scrape CPU',{exact:true}).first().waitFor();
  await viewer.getByText('prometheus:9090',{exact:true}).first().waitFor();
  const queries=result.request().postDataJSON().queries;
  assert(queries.some(q=>q.refId==='A'&&q.datasource.uid===ds.uid&&q.expr===expr));assert(frames.some(hasSelfScrape));
  mark('viewer opens saved resource');
  const original=await viewer.evaluate(async path=>{const r=await fetch(path,{cache:'no-store',redirect:'error'});return {code:r.status,saved:r.ok?await r.json():null};},resource);
  mark('viewer opens saved resource ('+original.code+')');assert.equal(original.code,200);
  const saved=original.saved;assert.equal(saved.metadata.name,uid);assert.equal(saved.spec.title,title);assert(saved.metadata.resourceVersion);
  return {saved,resource};
}
module.exports={hasSelfScrape,readDashboard,readSaved,resourcePath,ds,expr};

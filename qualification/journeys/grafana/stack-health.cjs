'use strict';
// Fixed GET-only returning-session check. Never follow a login redirect or
// carry issuer storage into the reader. A stopped monitor is not a web pass.
const assert=require('node:assert/strict');
const {identity}=require('./access.cjs');
const {origin}=require('../../journey_core/browser.cjs');
const app=origin('grafana');
const dashboard='/api/dashboards/uid/p0-stack-health';
const query='/api/datasources/proxy/uid/p0-prometheus/api/v1/query?query='+encodeURIComponent(
  'count(p0_doctor_unit_state and on(job,instance) (time() - p0_doctor_sample_timestamp_seconds <= 120) and on(job,instance) (time() - p0_doctor_sample_timestamp_seconds >= 0))');
const paths=new Set(['/api/user','/api/user/orgs',dashboard,query]);
function permit(method,url,body){
  return method==='GET'&&body===null&&url.startsWith(app+'/')&&paths.has(url.slice(app.length));
}
async function returning(browser,context,subject,role,units){
  assert.equal(process.env.PW_JOURNEY_SITE,'disposable');
  assert(Number.isSafeInteger(units)&&units>0&&units<=512);
  const cookies=(await context.cookies(app)).filter(c=>c.name==='grafana_session');
  assert.equal(cookies.length,1);
  assert(cookies[0].httpOnly&&cookies[0].secure&&cookies[0].domain===new URL(app).hostname);
  const reader=await browser.newContext({serviceWorkers:'block',storageState:{origins:[],cookies}});
  try{
    await reader.routeWebSocket('**/*',ws=>ws.close());
    await reader.route('**/*',route=>{
      const r=route.request();
      return permit(r.method(),r.url(),r.postData())?route.continue():route.abort();
    });
    const page=await reader.newPage();
    page.setDefaultTimeout(12000);
    // A JSON document establishes the page origin without loading any app JS.
    const response=await page.goto(app+dashboard,{waitUntil:'domcontentloaded'});
    assert.equal(response.status(),200);assert.equal(response.url(),app+dashboard);
    const {dashboard:d}=await response.json();
    assert(d.uid==='p0-stack-health'&&d.title==='Stack Health · Services'&&d.panels.length===6);
    await identity(page,subject,role);
    const fresh=await page.evaluate(async ({query,units})=>{
      const r=await fetch(query,{cache:'no-store',redirect:'error'});
      if(!r.ok)return false;
      const {data,status}=await r.json();
      return status==='success'&&data.resultType==='vector'&&data.result.length===1&&data.result[0].value[1]===String(units);
    },{query,units});
    assert(fresh);
    return {dashboardVersion:d.version};
  }finally{await reader.close();}
}
module.exports={permit,returning};

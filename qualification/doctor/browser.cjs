'use strict';
// Private one-use browser for the new disposable OWNER1 guest only.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const {networkArgs,credential,issuer,origin}=require('../journey_core/browser.cjs');
const {accountPage,logout}=require('../journeys/keycloak/web.cjs');
const {chromium}=require('../journeys/seafile/node_modules/playwright-core');
const {begin,authorization,signIn,identity}=require('../journeys/grafana/access.cjs');
const app=origin('grafana'),dir=process.env.PW_SITE;
let stage=40;
function launch(hosts){
  return chromium.launch({executablePath:'/usr/bin/chromium',chromiumSandbox:true,args:networkArgs(hosts)});
}
function witness(name){
  fs.writeFileSync(path.join(dir,name),process.env.DOCTOR_RUN+' '+name+'\n',{flag:'wx',mode:0o600});
}
async function isolatedFailure(){
  // Real Chromium DNS failure, not a simulated response. No credentials in this context.
  const browser=await launch(['grafana.datamancy.net']);
  try{
    const context=await browser.newContext({serviceWorkers:'block'}),page=await context.newPage();
    let challenges=0;
    page.on('request',r=>{if(authorization(r))challenges++;});
    const [failed]=await Promise.all([
      page.waitForEvent('requestfailed',{predicate:authorization,timeout:30000}),
      begin(page,{noWaitAfter:true})
    ]);
    assert.equal(failed.failure().errorText,'net::ERR_NAME_NOT_RESOLVED');
    assert.equal(challenges,1);
    assert(!(await context.cookies(app)).some(v=>v.name==='grafana_session'));
  }finally{await browser.close();}
}
async function run(){
  assert.equal(issuer,'https://auth.datamancy.net');assert.equal(app,'https://grafana.datamancy.net');
  assert.equal(process.env.PW_JOURNEY_SITE,'disposable');assert.equal(process.env.PW_REAL_DOMAIN,'yes');
  assert.match(process.env.DOCTOR_RUN,/^[0-9a-f]{64}$/);
  const id=credential('owner','issuer'),state={},profile={email:'scopeowner@p0.invalid'};
  assert.equal(id.user,'scopeowner');
  const browser=await launch(['auth.datamancy.net','grafana.datamancy.net']);
  async function fresh(){
    const c=await browser.newContext({serviceWorkers:'block'});
    await c.route('**/*',r=>[issuer,app].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
    return c;
  }
  try{
    stage=41;const first=await fresh(),initial=await accountPage(first,id,state,true,profile);
    assert(crypto.createHash('sha256').update(initial.subject).digest('hex')===process.env.EXPECTED_SUBJECT_DIGEST);
    stage=42;await logout(initial.page);await first.close();
    stage=43;state.singleLogin=true;
    const second=await fresh(),again=await accountPage(second,id,state,false,profile);
    assert(again.subject===initial.subject);
    stage=44;await isolatedFailure();witness('issuer-navigation-failed');
    stage=45;const ack=path.join(dir,'observed');
    for(let i=0;i<600&&!fs.existsSync(ack);i++)await new Promise(r=>setTimeout(r,100));
    assert(fs.readFileSync(ack,'utf8')===process.env.DOCTOR_RUN);
    stage=46;const p=await signIn(second,null);
    await identity(p,again.subject,'Editor');
    assert.equal((await second.cookies(app)).filter(v=>v.name==='grafana_session').length,1);
    stage=48;
    const dashboard=await p.evaluate(async()=>{
      const r=await fetch('/api/dashboards/uid/p0-stack-health',{cache:'no-store',redirect:'error'});
      if(!r.ok)return false;
      const {dashboard:d}=await r.json();
      return d.uid==='p0-stack-health'&&d.title==='Stack Health · Services'&&d.panels.length===6;
    });
    assert(dashboard);
    stage=49;
    let freshData=false;
    for(let i=0;i<12&&!freshData;i++){
      freshData=await p.evaluate(async expected=>{
        const expr='count(p0_doctor_unit_state and on(job,instance) (time() - p0_doctor_sample_timestamp_seconds <= 120))';
        const r=await fetch('/api/datasources/proxy/uid/p0-prometheus/api/v1/query?query='+encodeURIComponent(expr),{cache:'no-store',redirect:'error'});
        if(!r.ok)throw Error('query refused');
        const {data,status}=await r.json();
        if(status!=='success'||data.resultType!=='vector'||data.result.length>1)throw Error('invalid result');
        return data.result.length===1&&data.result[0].value[1]===expected;
      },process.env.EXPECTED_UNITS);
      if(!freshData)await p.waitForTimeout(3000);
    }
    assert(freshData);
    stage=50;
    await p.goto(app+'/d/p0-stack-health/stack-health-services');
    await p.getByText('Observer age · seconds (>120 stale)',{exact:true}).first().waitFor();
    stage=51;
    const {returning}=require('../journeys/grafana/stack-health.cjs');
    const returned=await returning(browser,second,again.subject,'Editor',Number(process.env.EXPECTED_UNITS));
    stage=52;
    const repeated=await returning(browser,second,again.subject,'Editor',Number(process.env.EXPECTED_UNITS));
    assert(Number.isSafeInteger(returned.dashboardVersion));
    assert.deepEqual(repeated,returned);
    stage=47;await logout(again.page);await second.close();
  }finally{await browser.close();}
  witness('editor-verified');
}
run().catch(()=>{process.exitCode=stage;});

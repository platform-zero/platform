'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {launch}=require('../../qualification/journey_core/browser.cjs');
const {user,dashboard,origin,ds,expr,denyOverwrite}=require('../../qualification/journeys/grafana/web.cjs');
const {readSaved,hasSelfScrape}=require('../../qualification/journeys/grafana/readback.cjs');
const native=require('./native.cjs')('grafana');
let stage='admission';
function mark(s){stage=s;console.log('Dashboard native:',s);}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(process.env.PW_GRAFANA_MODE,'direct');
  const {active,retired,name,login,uid:actorUid}=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'dashboard-grants')));
  assert.match(name,/^review-[0-9a-f]{12}$/);assert(active&&retired&&active!==retired&&login);
  const title='Scrape readings '+name.slice(7);
  mark('retired token denial');assert.equal((await native(retired,'search',title)).status,401);
  mark('query self scrape');
  // Fresh Prometheus may not have reached its first scrape. Only poll the
  // fixed read query on a valid empty result; never retry a dashboard write.
  for(let attempt=0;attempt<13;attempt++){
    const to=Date.now(),query=await native(active,'query',ds.uid,{from:to-300000,to,expression:expr});
    const a=query.result?.results?.A;
    assert(a&&!a.error&&Array.isArray(a.frames));
    if(a.frames.some(hasSelfScrape))break;
    assert(a.frames.every(f=>f.data.values.every(col=>!col.length))&&attempt<12,'self scrape not witnessed');
    await require('node:timers/promises').setTimeout(5000);
  }
  mark('new dashboard');const payload=dashboard(undefined,title);delete payload.uid;
  const result=await native(active,'create','@root',payload);assert.equal(result.result.status,'success');
  const uid=result.result.uid;assert.match(uid,/^[a-zA-Z0-9_-]{1,40}$/);
  const b=await launch(origin);
  try{
    mark('personal viewer');const viewer=await user(b,'reader');
    const {resource,saved}=await readSaved(viewer,{title,uid,ds,expr},mark);
    mark('independent attribution');
    const annotations=saved.metadata.annotations??{};
    // Grafana 13 exposes the immutable identity on the viewer's versioned
    // resource. Its legacy metadata endpoint denied this viewer (403). Do
    // not give the viewer an Editor token or accept a display name instead.
    assert.match(actorUid,/^[a-zA-Z0-9_-]{1,64}$/);
    for(const key of ['createdBy','updatedBy']){
      mark('viewer verifies '+key);
      assert.equal(annotations['grafana.app/'+key],'service-account:'+actorUid);
    }
    await require('../../qualification/journey_core/review.cjs')(viewer,origin);
    mark('viewer cannot overwrite');assert.equal(await denyOverwrite(viewer,resource,saved),403);
    mark('verify original');const after=(await native(active,'dashboard',uid)).result;
    assert.equal(after.dashboard.title,title);assert.equal(after.dashboard.version,result.result.version);
    console.log(JSON.stringify({journey:'grafana.native-dashboard',attributed:true,revoked:401,overwrite:403,selfScrape:true}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('Dashboard failed:',stage,e.name,String(e.stack).match(/(?:grafana|web|readback)\.cjs:\d+/g));process.exitCode=1;});

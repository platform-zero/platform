'use strict';
// Direct application authorization, not Keycloak, the external Plus API, or the stock phone case.
const assert=require('node:assert/strict');
const {credential,origin}=require('../../qualification/journey_core/browser.cjs');
const {journey}=require('../../qualification/journeys/donetick/web.cjs');
const {nextAssignment,verifyAssignment}=require('../../qualification/journeys/donetick/readback.cjs');
const request=require('./client-link.cjs');
const native=require('./native.cjs')('donetick');
const fixture=require('./native.cjs')('donetick',{witness:true});
const site=origin('donetick-native');
const driver=journey({direct:true,site});
async function session(role,operation){
  const id=credential(role,'native');
  const auth=(path,data,status)=>request(site,'POST','/api/v1/auth/'+path,data,status);
  const login=await auth('login',{username:id.user,password:id.password});
  assert(!login.mfaRequired&&login.access_token&&login.refresh_token);
  const refresh={refresh_token:login.refresh_token};
  try{await operation(login.access_token);}
  finally{
    await auth('logout',refresh);
    const rejected=await auth('refresh',refresh,401);
    assert.equal(rejected.code,'INVALID_REFRESH_TOKEN');
  }
}
// This is a separate native setup on a fresh site, not fallback after any UI submission.
// Chromium reports offline in a loopback-only namespace; the web editor queues offline creates.
async function createDaily(member){
  const title='Water basil '+require('node:crypto').randomBytes(5).toString('hex');
  const due=new Date().toISOString().split('.')[0]+'Z';
  let id;
  await session('owner',async token=>{
    const answer=await fixture(token,'daily',String(member),{title,due});
    id=answer.result?.res;assert(Number.isSafeInteger(id)&&id>0);
  });
  return {title,id};
}
async function complete(task,before){
  const id=String(task.id);
  await session('outsider',async token=>assert.equal((await fixture(token,'show',id)).status,404));
  await session('reader',async token=>{
    const read=async()=>{
      const row=(await native(token,'show',id)).result.res;
      assert.equal(row.id,task.id);assert.equal(row.name,task.title);return row;
    };
    const assigned=await read();assert.equal(assigned.assignedTo,before.assignedTo);
    assert.equal(assigned.nextDueDate,before.nextDueDate);
    const result=await native(token,'do',id);assert(result.result);
    verifyAssignment(await read(),nextAssignment(before));
  });
  console.log('DoneTick native: direct assignee, one acknowledgement, visitor 404, refresh grants revoked');
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(site,'https://donetick-native.p0.home.arpa');
  const completion=await driver.web(false,complete,createDaily);
  if(process.env.P0_NATIVE_LANE_FD){
    // Only the integrated harness supplies a lane FD and a fresh run directory.
    assert.match(completion,/^[0-9a-f]{64}$/);
    require('node:fs').writeFileSync('donetick.sha256',completion,{flag:'wx',mode:0o600,flush:true});
  }
}
main().catch(e=>{console.error('Tasks native failed:',driver.stage,e.name,String(e.stack).match(/(?:donetick|web|readback|client-link)\.cjs:\d+/g));process.exitCode=1;});

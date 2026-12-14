'use strict';
// A diagnostic, not a variant of the release journey. Leave the issuer's
// original session intact and idle, with no page refreshing its tokens.
const assert=require('node:assert/strict');
const {setTimeout:sleep}=require('node:timers/promises');
const {launch,credential,origin}=require('../../journey_core/browser.cjs');
const {accountPage,context,issuerSession,logout,operatorProfile}=require('./web.cjs');
const {idle}=require('./journey.json');
const progress=require('../../full_stack/client-stage.cjs').clientMarker('keycloak');
let stage='idle-launch';
function mark(next){stage=next;progress(next);}

async function enroll(c){
  const id=credential('owner','issuer'),profile=operatorProfile('identity',id),state={};
  mark('account-enrollment');
  const {page,subject}=await accountPage(c,id,state,true,profile);
  mark('issuer-session');
  assert(await issuerSession(c),'missing issuer session before idle');
  await page.close();
  assert.equal(c.pages().length,0);
  return {user:id.user,profile,state,subject}; // not the initial password or mailbox
}
async function afterIdle(c,{user,profile,state,subject}){
  mark('idle-wait');
  const started=performance.now();
  // The disposable realm idle deadline is 900 s, plus the provider's
  // propagation allowance. No clock changes, cookie clearing or logout.
  await sleep(idle.waitSeconds*1000);
  const elapsed=Math.floor(performance.now()-started);
  assert(elapsed>=idle.waitSeconds*1000-10);
  assert.equal(c.pages().length,0);
  mark('returning-login');
  const next=await accountPage(c,{user},state,false,profile);
  mark('subject-check');assert.equal(next.subject,subject);
  mark('issuer-signout');await logout(next.page);
  return {idleSeconds:Math.floor(elapsed/1000),passwordAndOtp:true,sameSubject:true};
}
async function run(){
  const b=await launch(origin('prometheus'));
  try{
    const c=await context(b),account=await enroll(c);
    delete process.env.PW_MAIL_PORT;
    delete process.env.PW_SITE;
    console.log('Enrolled, beginning unmodified session idle interval');
    console.log(JSON.stringify(await afterIdle(c,account)));
  }finally{await b.close();}
}
if(require.main===module)run().catch(e=>{
  const where=e.stack?.match(/(?:idle|identity|browser|web)\.cjs:\d+/)?.[0];
  const kind=e.message?.match(/net::ERR_[A-Z_]+|Execution context was destroyed|Target closed|Navigation interrupted|Invalid VM credential/)?.[0];
  console.error('Idle sign-in failed:',stage,e.name,where||'unknown',kind||'other');
  process.exitCode=require('../../full_stack/failure-step.cjs')('keycloak',stage);
});

'use strict';
const assert=require('node:assert/strict');
const {test}=require('node:test');
const vm=require('node:vm');
const {passwordDenial}=require('./sso.cjs');
const {visitorStatus,dismissPrompt,pendingCompletion}=require('./web.cjs');
const {procedure}=require('../../journey_core/progress.cjs');

test('stale owner reads never repeat completion or authorize a mismatched task',async()=>{
  const before={id:8,name:'fixture',frequencyType:'daily',assignedTo:7,nextDueDate:'2026-12-20T10:00:00Z'};
  const after={...before,nextDueDate:'2026-12-21T10:00:00Z'};
  const events=[];let writes=0,reads=0;
  const plan=procedure(['once','read'],(...row)=>events.push(row));
  await plan.once(1,async()=>++writes);
  await assert.rejects(plan.once(1,async()=>++writes),/invalid step/);
  assert.throws(()=>plan.finish(),/incomplete/);
  assert.equal(await plan.read(2,async()=>++reads>720?after:before,
    row=>pendingCompletion(before,row),async()=>{}),after);
  plan.finish();assert.equal(writes,1);assert.equal(reads,721);
  assert.equal(events.filter(([k,s,a])=>k===12&&s===2&&a===1).length,720);
  for(const patch of [{id:9},{assignedTo:4},{frequencyType:'weekly'},{nextDueDate:'2026-12-22T10:00:00Z'}])
    assert.throws(()=>pendingCompletion(before,{...before,...patch}));
});

test('uncertain writes and failed probes are terminal',async()=>{
  let calls=0;
  const plan=procedure(['once']);
  const action=async()=>{calls++;throw Error('ack lost');};
  await assert.rejects(plan.once(1,action),/ack lost/);
  await assert.rejects(plan.once(1,action),/invalid step/);assert.equal(calls,1);
  const read=procedure(['read']);
  await assert.rejects(read.read(1,action,()=>true,async()=>{}),/ack lost/);
  await assert.rejects(read.read(1,action,()=>true,async()=>{}),/invalid step/);assert.equal(calls,2);
});

test('optional timezone dismissal observes disappearance without repeating a click',async()=>{
  let clicks=0,visible=true;
  const probe={isVisible:async()=>visible,
    async waitFor({state,timeout}){assert.equal(state,'hidden');assert.equal(timeout,0);visible=false;},
    click({signal}){
      clicks++;
      return new Promise((_,reject)=>signal.addEventListener('abort',()=>{
        reject(Object.assign(new Error(),{name:'AbortError',cause:signal.reason}));
      },{once:true}));
    }};
  assert.equal(await dismissPrompt(probe,0),true);
  assert.equal(await dismissPrompt(probe,0),false);
  assert.equal(clicks,1);
  visible=true;
  await assert.rejects(dismissPrompt({...probe,click:async()=>{throw new Error('genuine failure');}},0),/genuine failure/);
});

test('visitor detail and edit require object absence, not generic denial',()=>{
  assert.equal(visitorStatus({status:()=>404}),404);
  for(const code of [200,302,401,403,429,500,'404']){
    assert.throws(()=>visitorStatus({status:()=>code}),assert.AssertionError);
  }
});

const app=require('../../journey_core/browser.cjs').origin('donetick');
const steps=new Map(require('../../full_stack/failure-steps.json').donetick);
const reason='Password authentication is disabled on this instance. Please sign in with SSO.';

function fixture({status=403,error=reason,cookies=['_p0v3_edge'],location=new URL(app+'/login')}={}){
  const requests=[],labels=[];
  const page={
    url:()=>app+'/login',context:()=>({cookies:async target=>{
      assert.equal(target,app);return cookies.map(name=>({name}));
    }}),
    evaluate:(probe,expected)=>vm.runInNewContext(`(${probe})(expected)`,{
      expected,location,AbortSignal,fetch:async(path,options)=>{
        requests.push(path);
        assert.equal(options.method,'POST');assert.equal(options.redirect,'manual');
        assert.equal(options.body,'{}');assert.equal(options.headers['Content-Type'],'application/json');
        // A potentially submitted login probe is never retried. Inactivity is
        // enforced outside the browser, not by an independent fetch clock.
        assert.equal(options.signal,undefined);
        if(status===null)throw Error('private transport error');
        return {status,json:async()=>({error})};
      }
    })
  };
  return {run:()=>passwordDenial(page,label=>labels.push(steps.get(label))),requests,labels};
}

test('one empty login request requires the pinned native denial, not an edge status',async()=>{
  const ok=fixture();await ok.run();assert.deepEqual(ok.requests,['/api/v1/auth/login']);
  for(const [status,label] of [[403,'foreign'],[0,'redirect'],[429,'throttled'],[502,'bad-gateway'],
                               [500,'server-error'],[200,'response'],[null,'transport']]){
    const check=fixture({status,error:'private response text'});
    await assert.rejects(check.run(),/^Error: native password refusal not (?:verified|observed)$/);
    assert.deepEqual(check.labels,['password-denial-'+label]);
    assert.deepEqual(check.requests,['/api/v1/auth/login']);
  }
});

test('no login probe without the gateway, after native sign-in, or on a replaced document',async()=>{
  for(const options of [{cookies:[]},{cookies:['_p0v3_edge','refresh_token']},
                       {location:new URL(app+'/auth/oauth2')},{location:new URL('https://other.invalid/login')}]){
    const check=fixture(options);await assert.rejects(check.run());assert.deepEqual(check.requests,[]);
  }
});

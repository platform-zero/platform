'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {challenge}=require('./issuer.cjs');

function trial(start,after,delay=0,origin='https://localhost:18443'){
  const state={waits:[],fills:0,clicks:0};
  const field={waitFor:async()=>{},fill:async value=>{
    assert.match(value,/^\d{6}$/);state.fills++;start+=delay;
  }};
  const form={filter({has}){assert.equal(has,field);return this;},locator(){return this;},first(){return this;},
    click:async()=>{state.clicks++;if(state.lost)throw Error('lost');}};
  const page={url:()=>origin,locator:s=>s==='form'?form:field};
  state.submit=()=>challenge(page,{after,secret:'fixture'},()=>start,async ms=>{state.waits.push(ms);start+=ms;});
  return state;
}

test('private issuer waits before filling an expiring or previously consumed OTP slot',async()=>{
  for(const [start,after,wait] of [[60001,1,[]],[84000,1,[6100]],[89999,0,[101]],[61234,2,[28866]]]){
    const s=trial(start,after);await s.submit();
    assert.deepEqual(s.waits,wait);assert.equal(s.fills,1);assert.equal(s.clicks,1);
  }
});

test('private issuer refuses stale and foreign forms and never repeats an uncertain submit',async()=>{
  for(const s of [trial(61000,3),trial(61000,-1),trial(61000,0,0,'https://elsewhere.invalid')]){
    await assert.rejects(s.submit());assert.equal(s.fills,0);assert.equal(s.clicks,0);
  }
  const stale=trial(83000,0,6000);await assert.rejects(stale.submit(),/stale/);
  assert.equal(stale.fills,1);assert.equal(stale.clicks,0);
  const lost=trial(61000,0);lost.lost=true;await assert.rejects(lost.submit(),/lost/);
  assert.equal(lost.fills,1);assert.equal(lost.clicks,1);
});

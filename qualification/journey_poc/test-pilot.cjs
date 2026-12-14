'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {plan,disposablePlans}=require('./profiles.cjs');
const {admit,appState,bindRead,readPass}=require('./read-pass.cjs');
const {readTask}=require('../journeys/donetick/readback.cjs');
const {readWindow,expression}=require('../journeys/prometheus/readback.cjs');

test('plan rejects unsupported routes and live effects before client construction',async()=>{
  assert.throws(()=>plan('small-direct','prometheus.read-window'),/unsupported entry/);
  assert.throws(()=>plan('live-repeat','prometheus.read-window','public'),/unsupported route/);
  assert.throws(()=>plan('live-repeat','donetick.complete-once'),/fixture action refused/);
  assert.throws(()=>plan('live-repeat','prometheus.prepare-window'),/fixture action refused/);
  assert.throws(()=>plan('something','donetick.read-assignment'),/unknown plan/);
  assert.throws(()=>disposablePlans('live-repeat','donetick'),/live execution disabled/);
  assert.equal(plan('live-repeat','prometheus.read-window','private').effect,'read');
  const unopened={newContext(){assert.fail('opened client');}};
  await assert.rejects(readPass(unopened,'live-repeat','donetick.read-assignment'),/live execution disabled/);
  await assert.rejects(readPass(unopened,'integrated-sso','donetick.complete-once'),/read/);
});
test('a read needs a same-site handle, issued state and an independent expectation before opening a context',async()=>{
  const profile='integrated-sso',id='donetick.read-assignment',browser={newContext:()=>assert.fail('opened client')};
  const state={origins:[{origin:plan(profile,id).origin}],cookies:[]};
  const f={task:{id:1,title:'synthetic'},expected:{member:1,dueMs:1000}};
  assert.throws(()=>bindRead(browser,profile,id,{task:f.task},state),/witness/);
  assert.throws(()=>bindRead(browser,profile,id,f,{origins:[],cookies:[]}),/state/);
  const handle=bindRead(browser,profile,id,f,state);
  for(const args of [[{},profile,id,handle],[browser,profile,id,{}],[browser,'small-direct',id,handle],[browser,profile,'prometheus.read-window',handle]]){
    await assert.rejects(readPass(...args),/foreign read handle/);
  }
});
test('reader has no setup method; success permits one repeat and failure consumes the handle',async()=>{
  const {cases}=require('./profiles.cjs');
  for(const c of Object.values(cases))assert.equal(c.prepare,undefined);
  const profile='integrated-sso',id='donetick.read-assignment',origin=plan(profile,id).origin;
  const resource={task:{id:8,title:'test'},expected:{member:2,dueMs:1000}};
  const state={origins:[{origin}],cookies:[]};
  let opened=0,closed=0,member=2;
  const page={setDefaultTimeout(){},setDefaultNavigationTimeout(){},url:()=>origin,goto(){},
    waitForResponse:async()=>({status:()=>200,json:async()=>({res:{name:'test',assignedTo:member,nextDueDate:'1970-01-01T00:00:01Z'}})}),
    getByText:()=>({first:()=>({waitFor(){}})})};
  const browser={async newContext(){
    opened++;return {async routeWebSocket(){},async route(){},async newPage(){return page;},async close(){closed++;}};
  }};
  const observe=handle=>readPass(browser,profile,id,handle);
  const handle=bindRead(browser,profile,id,resource,state);
  await observe(handle);await observe(handle);
  await assert.rejects(observe(handle),/foreign read handle/);
  member=4;
  const other=bindRead(browser,profile,id,resource,state);
  await assert.rejects(observe(other));await assert.rejects(observe(other),/foreign read handle/);
  assert.equal(opened,3);assert.equal(closed,3);
  assert.throws(()=>cases.prometheus.validate({end:90,first:[[89,'']]}));
});

test('only the canary, not another task or a write; public and native use the same resource contract',()=>{
  for(const profile of ['small-direct','integrated-sso']){
    const [,p]=disposablePlans(profile,'donetick'); const f={task:{id:31}};
    assert(admit(p,f,'GET',p.origin+'/api/v1/chores/31/details'));
    for(const [method,path] of [['GET','/api/v1/chores/32/details'],['POST','/api/v1/chores/31/do'],['GET','/api/v1/auth/logout'],['GET','/api/v1/chores/']])assert(!admit(p,f,method,p.origin+path));
    assert(!admit(p,f,'GET','https://wrong.invalid/chores/31'));
  }
});
test('query form POST is read-only only for the fixed range/series; reject other PromQL and jobs',()=>{
  const [,p]=disposablePlans('integrated-sso','prometheus'),f={end:151};const u=p.origin+'/api/v1/query';
  const q=new URLSearchParams({query:expression(f.end)}).toString();
  assert(admit(p,f,'POST',u,q));assert(admit(p,f,'GET',u+'?'+q));
  assert(!admit(p,f,'POST',u,'query=up'));assert(!admit(p,f,'GET',u+'?'+q+'&query=up'));
  assert(!admit(p,f,'POST',p.origin+'/-/reload',q));assert(!admit(p,f,'GET','https://wrong.invalid/query'));
});
test('returning contexts do not retain issuer origin storage or host cookies',()=>{
  const origin='https://app.example.test';const state=appState({cookies:[{domain:'.example.test'},{domain:'auth.example.test'},{domain:'badexample.test'},{domain:'app.example.test'}],origins:[{origin},{origin:'https://auth.example.test'}]},origin);
  assert.deepEqual(state,{cookies:[{domain:'.example.test'},{domain:'app.example.test'}],origins:[{origin}]});
});
test('task read fails on a different assignee or due date even when the title is right',async()=>{
  const p={goto(){},waitForResponse:async()=>({status:()=>200,json:async()=>({res:{name:'canary',nextDueDate:'2026-12-01T00:00:00Z',assignedTo:3}})}),getByText:()=>({first:()=>({waitFor(){}})})};
  const f={id:1,title:'canary'},t=Date.parse('2026-12-01T00:00:00Z');
  await readTask(p,'https://site.invalid',f,{member:3,dueMs:t});
  for(const exp of [{member:4,dueMs:t},{member:3,dueMs:t+1}])await assert.rejects(readTask(p,'https://site.invalid',f,exp));
});
test('sample read matches both the visible table and the original window',async()=>{
  const end=100,metric={__name__:'process_cpu_seconds_total',instance:'prometheus:9090',job:'prometheus'};
  const cell=n=>({innerText:async()=>n?'2 @ 90':'process_cpu_seconds_total{job="prometheus",instance="prometheus:9090"}'});
  const row={waitFor(){},getByRole:()=>({nth:cell})},p={getByRole:()=>({click(){},filter:()=>row}),locator:()=>({fill(){}}),waitForResponse:async()=>({status:()=>200,json:async()=>({status:'success',data:{resultType:'matrix',result:[{metric,values:[[90,'2']]}]}})})};
  await readWindow(p,'https://site.invalid',end,[[90,'2']]);await assert.rejects(readWindow(p,'https://site.invalid',end,[[90,'3']]));await assert.rejects(readWindow(p,'https://site.invalid',200));
});

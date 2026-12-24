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
  assert.throws(()=>disposablePlans('installed-direct','donetick'));
  assert.throws(()=>plan('installed-direct','donetick.complete-once'),/fixture action refused/);
  assert.throws(()=>plan('installed-direct','donetick.read-assignment','public'),/unsupported route/);
  assert.throws(()=>plan('installed-direct','prometheus.read-window'),/unsupported entry/);
  assert.equal(plan('live-repeat','prometheus.read-window','private').effect,'read');
  const unopened={newContext(){assert.fail('opened client');}};
  await assert.rejects(readPass(unopened,'live-repeat','donetick.read-assignment'),/live execution disabled/);
  await assert.rejects(readPass(unopened,'integrated-sso','donetick.complete-once'),/read/);
});
test('private corpus requires displayed title order and exact fixture links',async()=>{
  const {readSearch}=require('../journeys/searxng/readback.cjs');
  const {term,hits}=require('./fixtures.json').searxng.original;
  const url=()=>require('./routes.cjs').origin('websearch')+'/search';
  const read=rows=>{
    const field={fill:async()=>{},press:async()=>{},inputValue:async()=>term,waitFor:async()=>{},first(){return this;},
      evaluateAll:fn=>fn(rows.map(([textContent,href])=>({textContent,getAttribute:()=>href})))};
    const response={url,request:()=>({method:()=> 'POST',isNavigationRequest:()=>true}),status:()=>200};
    return readSearch({url,locator:()=>field,waitForLoadState:async()=>{},waitForResponse:async match=>{
      assert(match(response));return response;
    }},term,hits);
  };
  assert.deepEqual(await read(hits),hits);
  for(const rows of [[...hits].reverse(),[hits[0],hits[0]],hits.slice(1),[[hits[0][0],hits[1][1]],hits[1]]])
    await assert.rejects(read(rows));
});
function assignmentState(origin){
  return {origins:[{origin}],cookies:[{domain:new URL(origin).hostname.replace(/^[^.]+/,''),
    name:'_p0v3_edge',secure:true,httpOnly:true,sameSite:'Lax',value:'test-only',path:'/',expires:Date.now()/1000+900}]};
}
test('SSO task requires BOTH original app storage and gateway, never a refresh cookie or a second login',async t=>{
  const profile='integrated-sso',id='donetick.read-assignment',origin=plan(profile,id).origin;
  const browser={newContext(){assert.fail('opened after cutoff');}};
  let now=1000;t.mock.method(Date,'now',()=>now*1000);
  const state=assignmentState(origin),[edge]=state.cookies;
  const full={origins:[...state.origins,{origin:'https://issuer.invalid'}],cookies:[edge,
    {...edge,domain:new URL(origin).hostname,name:'refresh_token'},{...edge,domain:'auth.invalid'}]};
  assert.deepEqual(appState(full,origin),state);
  const fixture={task:{id:2,title:'test'},expected:{member:3,dueMs:1000}};
  for(const bad of [full,{...state,cookies:[]},{...state,origins:[]}])assert.throws(()=>bindRead(browser,profile,id,fixture,bad));
  const grant=bindRead(browser,profile,id,fixture,state);now=1050;
  assert.equal(await readPass(browser,profile,id,grant),'expired');
  await assert.rejects(readPass(browser,profile,id,grant),/foreign read handle/);
  const direct=plan('small-direct',id).origin;
  assert.deepEqual(appState({...state,origins:[{origin:direct}]},direct),{origins:[{origin:direct}],cookies:[]});
  bindRead(browser,'small-direct',id,fixture,{origins:[{origin:direct}],cookies:[]});
});
test('a read needs a same-site handle, issued state and an independent expectation before opening a context',async()=>{
  const profile='integrated-sso',id='donetick.read-assignment',browser={newContext:()=>assert.fail('opened client')};
  const state=assignmentState(plan(profile,id).origin);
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
  const state=assignmentState(origin);
  let opened=0,closed=0,member=2,fault,route;
  const listeners=new Map(),on=(name,fn)=>listeners.set(name,fn);
  const page={on,setDefaultTimeout(){},setDefaultNavigationTimeout(){},url:()=>origin,goto(){
    if(fault==='foreign'||fault==='detached'){
      const frame=()=>{if(fault==='detached')throw Error('unavailable');return {page:()=>({})};};
      const request=()=>({frame,method:()=>'GET',url:()=>origin+'/api/v1/chores/8',postData:()=>null});
      assert.equal(route({request,abort:()=>true,continue:()=>false}),true);
    }else if(fault)listeners.get(fault)();
  },
    waitForResponse:async()=>({status:()=>200,json:async()=>({res:{id:8,name:'test',assignedTo:member,nextDueDate:'1970-01-01T00:00:01Z'}})}),
    getByText:()=>({first:()=>({waitFor(){}})})};
  const browser={async newContext(){
    opened++;return {on,pages:()=>[page],cookies:async()=>state.cookies,async routeWebSocket(){},async route(_,fn){route=fn;},async newPage(){return page;},
      async newCDPSession(){return {on(){},async send(){}};},async close(){closed++;}};
  }};
  const observe=handle=>readPass(browser,profile,id,handle);
  const handle=bindRead(browser,profile,id,resource,state);
  await observe(handle);await observe(handle);
  await assert.rejects(observe(handle),/foreign read handle/);
  member=4;
  const other=bindRead(browser,profile,id,resource,state);
  await assert.rejects(observe(other));await assert.rejects(observe(other),/foreign read handle/);
  member=2;
  for(fault of ['page','crash','close','foreign','detached']){
    const interrupted=bindRead(browser,profile,id,resource,state);
    await assert.rejects(observe(interrupted),/read fenced/);
    await assert.rejects(observe(interrupted),/foreign read handle/);
  }
  assert.equal(opened,8);assert.equal(closed,8);
  assert.throws(()=>cases.prometheus.validate({end:90,first:[[89,'']]}));
});

test('only the canary, not another task or a write; public and native use the same resource contract',()=>{
  for(const profile of ['small-direct','integrated-sso']){
    const [,p]=disposablePlans(profile,'donetick'); const f={task:{id:31}};
    const path=p.origin+'/api/v1/chores/31/details';
    assert(admit(p,f,'GET',path));
    for(const suffix of ['?id=32','#other'])assert(!admit(p,f,'GET',path+suffix));
    for(const method of ['GET','HEAD'])assert(!admit(p,f,method,path,'id=32'));
    for(const [method,path] of [['GET','/api/v1/chores/32/details'],['POST','/api/v1/chores/31/do'],['GET','/api/v1/auth/logout'],['GET','/api/v1/chores/']])assert(!admit(p,f,method,p.origin+path));
    assert(!admit(p,f,'GET','https://wrong.invalid/chores/31'));
  }
});
test('query form POST is read-only only for the fixed range/series; reject other PromQL and jobs',()=>{
  const [,p]=disposablePlans('integrated-sso','prometheus'),f={end:151};const u=p.origin+'/api/v1/query';
  const q=new URLSearchParams({query:expression(f.end)}).toString();
  assert(admit(p,f,'POST',u,q));assert(admit(p,f,'GET',u+'?'+q));
  assert(admit(p,f,'GET',u+'?'+q+'&time=1797506581.072&stats=true'));
  for(const suffix of ['&stats=other','&time=nan','&time=1797506581&time=1797506582','&limit=1']){
    assert(!admit(p,f,'GET',u+'?'+q+suffix));assert(!admit(p,f,'POST',u,q+suffix));
  }
  assert(!admit(p,f,'POST',u+'?limit=1',q));
  assert(!admit(p,f,'POST',u,'query=up'));assert(!admit(p,f,'GET',u+'?'+q+'&query=up'));
  assert(!admit(p,f,'POST',p.origin+'/-/reload',q));assert(!admit(p,f,'GET','https://wrong.invalid/query'));
});
test('returning contexts do not retain issuer origin storage or host cookies',()=>{
  const origin='https://app.example.test';const state=appState({cookies:[{domain:'.example.test'},{domain:'auth.example.test'},{domain:'badexample.test'},{domain:'app.example.test'}],origins:[{origin},{origin:'https://auth.example.test'}]},origin);
  assert.deepEqual(state,{cookies:[{domain:'app.example.test'}],origins:[{origin}]});
});
test('edge callback binds actual Set-Cookie and browser state without retaining a value',()=>{
  const {checkCookie}=require('../journeys/keycloak/consumer.cjs');
  const {gateway}=require('../journey_core/routes.cjs');
  const domain=new URL(gateway).hostname.slice('keycloak-auth'.length);
  const cookie={domain,path:'/',name:'_p0v3_edge',value:'never-retain',secure:true,httpOnly:true,sameSite:'Lax',expires:1900.3};
  const header=`_p0v3_edge=never-retain; Path=/; Domain=${domain.slice(1)}; Max-Age=900; HttpOnly; Secure; SameSite=Lax`;
  assert.equal(checkCookie(['_p0v3_edge_csrf=; Max-Age=0',header],[cookie],302,1000),undefined);
  for(const headers of [[],[header,header],[header+'; Secure'],[header+'; Domain='+domain],[header.replace('900','910')],
    [header.replace('Lax','None')],[header.replace('HttpOnly; ','')],[header.replace('Secure; ','')],
    [header.replace('Path=/','Path=/other')],[header.replace(domain.slice(1),'other.invalid')]]){
    assert.throws(()=>checkCookie(headers,[cookie],302,1000));
  }
  for(const delta of [{httpOnly:false},{secure:false},{value:'changed'},{expires:1940},{sameSite:'None'}]){
    assert.throws(()=>checkCookie([header],[{...cookie,...delta}],302,1000));
  }
  assert.throws(()=>checkCookie([header],[cookie],200,1000));
});

test('expired edge grant blocks before client construction and cannot be replayed',async t=>{
  const profile='integrated-sso',id='prometheus.read-window',origin=plan(profile,id).origin;
  const browser={newContext(){assert.fail('session renewed');}};
  const cookie={domain:new URL(origin).hostname.slice('prometheus'.length),name:'_p0v3_edge',secure:true,httpOnly:true,sameSite:'Lax',value:'test-only',path:'/',expires:1900};
  const state=appState({origins:[{origin}],cookies:[cookie,{...cookie,name:'other'},{...cookie,secure:false},{...cookie,httpOnly:false}]},origin);
  assert.deepEqual(state,{origins:[],cookies:[cookie]});
  const fixture={end:90,first:[[89,'1']]};
  let now=1000;t.mock.method(Date,'now',()=>now*1000);
  assert.throws(()=>bindRead(browser,profile,id,fixture,{...state,cookies:[{...cookie,expires:9000}]}),/expiry/);
  const handle=bindRead(browser,profile,id,fixture,state);
  const beforeRefresh=bindRead(browser,profile,id,fixture,state);
  const rollback=bindRead(browser,profile,id,fixture,state);
  const monotonic=bindRead(browser,profile,id,fixture,state);
  now=999;
  assert.equal(await readPass(browser,profile,id,rollback),'expired');
  now=1001;
  const {performance}=require('node:perf_hooks');
  const tick=performance.now();
  t.mock.method(performance,'now',()=>tick+50000);
  assert.equal(await readPass(browser,profile,id,monotonic),'expired');
  performance.now.mock.restore();
  now=1050; // the refresh threshold at 1060 must never be crossed by a read
  assert.equal(await readPass(browser,profile,id,beforeRefresh),'expired');
  now=1900;
  assert.equal(await readPass(browser,profile,id,handle),'expired');
  await assert.rejects(readPass(browser,profile,id,handle),/foreign read handle/);
});
test('refuse a redirect or session mutation before following a second hop',async()=>{
  const {guardResponses}=require('./read-pass.cjs');
  for(const [code,header,blocked] of [[200,'Content-Type',false],[302,'Location',true],[200,'sEt-COOkie',true],[200,'Refresh',true]]){
    const listeners={},messages=[];
    const check=await guardResponses({async clearCookies(){},async newCDPSession(){return {
      on(name,fn){listeners[name]=fn;},async send(...args){messages.push(args);},
    };}},{});
    assert.equal(messages[0][0],'Network.enable');
    assert.equal(messages[1][1].patterns[0].requestStage,'Response');
    listeners['Network.responseReceivedExtraInfo']({headers:{[header]:'not inspected'}});
    listeners['Fetch.requestPaused']({requestId:'1',responseStatusCode:code,responseHeaders:[]});
    assert.equal(messages[2][0],blocked?'Fetch.failRequest':'Fetch.continueRequest');
    if(blocked)assert.throws(check);else check();
  }
});
test('task read fails on a different ID, assignee or due date even when the title is right',async()=>{
  const p={goto(){},waitForResponse:async()=>({status:()=>200,json:async()=>({res:{id:1,name:'canary',nextDueDate:'2026-12-01T00:00:00Z',assignedTo:3}})}),getByText:()=>({first:()=>({waitFor(){}})})};
  const f={id:1,title:'canary'},t=Date.parse('2026-12-01T00:00:00Z');
  await readTask(p,'https://site.invalid',f,{member:3,dueMs:t});
  await assert.rejects(readTask(p,'https://site.invalid',{...f,id:2},{member:3,dueMs:t}));
  for(const exp of [{member:4,dueMs:t},{member:3,dueMs:t+1}])await assert.rejects(readTask(p,'https://site.invalid',f,exp));
});
test('sample read matches both the visible table and the original window',async()=>{
  const end=100,metric={__name__:'process_cpu_seconds_total',instance:'prometheus:9090',job:'prometheus'};
  const cell=n=>({innerText:async()=>n?'2 @ 90':'process_cpu_seconds_total{job="prometheus",instance="prometheus:9090"}'});
  const row={waitFor(){},getByRole:()=>({nth:cell})};
  let expr='';
  const p={getByRole:()=>({click(){},filter:()=>row}),locator:()=>({click(){},press(){},innerText:()=>expr}),
    keyboard:{insertText(value){expr=value;}},waitForRequest(match){
      const req={url:()=>'https://site.invalid/api/v1/query',method:()=>'POST',redirectedFrom:()=>null,
        postData:()=>new URLSearchParams({query:expr}).toString(),
        response:async()=>({status:()=>200,json:async()=>({status:'success',data:{resultType:'matrix',result:[{metric,values:[[90,'2']]}]}})})};
      assert(match(req));
      assert(!match({...req,postData:()=>new URLSearchParams({query:'up'}).toString()}));
      assert(!match({...req,redirectedFrom:()=>req}));
      assert(!match({...req,url:()=>'https://foreign.invalid/api/v1/query'}));
      return req;
    }};
  const {samples}=require('../journeys/prometheus/readback.cjs');
  for(const values of [[[90,'2'],[90,'3']],[[95,'3'],[90,'2']],[[91,'']],[[92,'NaN']],[[40,'2']]])
    assert.throws(()=>samples({metric,values},end));
  await readWindow(p,'https://site.invalid',end,[[90,'2']]);await assert.rejects(readWindow(p,'https://site.invalid',end,[[90,'3']]));await assert.rejects(readWindow(p,'https://site.invalid',200));
});

'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {fixturePreflight}=require('./element-preflight-model.cjs');
const url='https://source.invalid/home', destination='https://peer.invalid/read';
const snapshot={frame:'main',loader:'committed',url,revision:3};
function input() {
  const parent={requestId:'parent',frameId:snapshot.frame,loaderId:snapshot.loader,documentURL:url,type:'Fetch',
    initiator:{type:'script'},request:{method:'GET',url:destination,headers:{'X-Fixture':'synthetic'}}};
  const opt={requestId:'preflight',loaderId:'',type:'Other',initiator:{type:'preflight',requestId:parent.requestId},
    request:{method:'OPTIONS',url:destination,headers:{Origin:new URL(url).origin,
      'Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'x-fixture'}}};
  const event=(n,resourceType)=>({frameId:snapshot.frame,requestId:'pause-'+n.requestId,networkId:n.requestId,
    resourceType,request:structuredClone(n.request)});
  const wrap=event=>({event,snapshot:{...snapshot}});
  const network=[wrap(opt),wrap(parent)];
  const paused=wrap(event(opt,'Other'));
  return {gate:fixturePreflight({snapshot,destination}),current:{...snapshot},network,paused,get:wrap(event(parent,'XHR'))};
}
const refused=/Fixture CORS request refused/;

test('one exact OPTIONS and its GET correlate without requiring their pause order',()=>{
  for(const optsFirst of [true,false]) {
    const m=input(), events=optsFirst?[m.paused,m.get]:[m.get,m.paused];
    for(const paused of events)assert.deepEqual(m.gate.inspect({...m,paused}),{method:paused.event.request.method,parent:'parent'});
    assert.throws(()=>m.gate.inspect(m),refused);
  }
});

test('a missing parent waits, without treating an exact Origin as proof',()=>{
  const m=input();
  assert.equal(m.gate.inspect({...m,network:[m.network[0]]}),null);
  assert.deepEqual(m.gate.inspect(m),{method:'OPTIONS',parent:'parent'});
  assert.throws(()=>m.gate.inspect(m),refused);
  assert.throws(()=>m.gate.inspect({...m,paused:m.get}),refused);
});

test('foreign, stale, ambiguous or inconsistent parent evidence closes the lane',()=>{
  for(const mutate of [
    m=>{m.network[1].event.frameId='foreign';},m=>{m.network[1].event.loaderId='new-loader';},
    m=>{m.network[1].event.request.url=destination+'?other';},m=>{m.current.revision++;},
    m=>{m.paused.snapshot.revision--;},m=>{m.network[1].snapshot.revision--;},
    m=>{m.network[0].event.initiator.requestId='preflight';},m=>{m.network[0].event.loaderId=snapshot.loader;},
    m=>{m.network[1].event.initiator.type='other';},m=>{m.network[1].event.redirectResponse={status:302};},
    m=>{m.network.push(structuredClone(m.network[1]));},
  ]) {
    const m=input();mutate(m);assert.throws(()=>m.gate.inspect(m),refused);
    const repaired=input();assert.throws(()=>m.gate.inspect(repaired),refused);
  }
});

test('options never authorize a different requested method, headers, URL or credential',()=>{
  for(const mutate of [
    m=>{m.network[0].event.request.headers['Access-Control-Request-Method']='POST';},
    m=>{m.network[0].event.request.headers['Access-Control-Request-Headers']='authorization,x-fixture';},
    m=>{m.network[0].event.request.headers.origin=new URL(url).origin;},
    m=>{m.network[0].event.request.headers.Origin='https://foreign.invalid';},
    m=>{m.network[1].event.request.headers.Authorization='not-a-real-credential';},
    m=>{m.paused.event.request.url=destination+'?other';},m=>{m.paused.event.responseStatusCode=200;},
  ]) {const m=input();mutate(m);assert.throws(()=>m.gate.inspect(m),refused);}
});

test('a second GET must still belong to the same original Network request',()=>{
  const m=input();assert.deepEqual(m.gate.inspect(m),{method:'OPTIONS',parent:'parent'});
  const other=structuredClone(m.network[1]);other.event.requestId='new';
  m.get.event.networkId='new';
  assert.throws(()=>m.gate.inspect({...m,paused:m.get,network:[other]}),refused);
});

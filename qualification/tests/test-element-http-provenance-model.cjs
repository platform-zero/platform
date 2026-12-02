'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {correlate,pairObservation} = require('./element-http-provenance-model.cjs');
const committed = {url:'https://source.invalid/home', loader:'old'};
const urls = ['https://source.invalid/start','https://second.invalid/finish'];
function model() {
  const frame = 'main', networkId = 'new';
  return {
    frame, committed:{...committed},
    pauses: urls.map((url,i)=>({prior:{...committed},e:{frameId:frame, resourceType:'Document',
      requestId:'hop'+i, networkId, request:{url,method:'GET'}, ...(i ? {redirectedRequestId:'hop0'} : {})}})),
    network: urls.map((url,i)=>({frameId:frame, type:'Document', loaderId:'new',
      requestId:networkId, request:{url,method:'GET'}, ...(i ? {redirectResponse:{url:urls[0],status:302,
        headers:{Location:urls[1]},fromServiceWorker:false}} : {})})),
  };
}

test('a direct request and its next hop retain the original committed document',()=>{
  const input=model();
  assert.deepEqual(correlate(input),urls.map((destination,i)=>({committedURL:committed.url,
    committedLoader:committed.loader,redirectFrom:urls[i-1]??null,redirectStatus:i?302:null,destination})));
  input.pauses.pop();input.network.pop();
  assert.equal(correlate(input)[0].redirectFrom,null);
});

test('pairing uses browser IDs and request facts, not arrival order',()=>{
  const input=model(), second=input.pauses[1].e;
  const sameURLDifferentId={...input.network[1],requestId:'unrelated'};
  assert.equal(pairObservation(input.frame,second,[input.network[0],sameURLDifferentId]),null);
  assert.equal(pairObservation(input.frame,second,[input.network[1],sameURLDifferentId,input.network[0]]),input.network[1]);
  assert.throws(()=>pairObservation(input.frame,second,[input.network[1],input.network[1]]));
  assert.throws(()=>pairObservation('different-frame',second,input.network));
});

test('the form fixture expressly requires one POST followed by a 303 to GET',()=>{
  const input=model();
  input.entryMethod='POST'; input.pauses[0].e.request.method='POST'; input.network[0].request.method='POST';
  input.network[1].redirectResponse.status=303;
  assert.equal(correlate(input)[1].redirectFrom,urls[0]);
  assert.throws(()=>correlate({...input,entryMethod:'GET'}));
  input.network[1].redirectResponse.status=307;
  assert.throws(()=>correlate(input));
});

test('missing, stale and mismatched browser facts do not produce a projection',()=>{
  for (const change of [
    m=>m.pauses.pop(),
    m=>{m.pauses[1].prior.loader='new';},
    m=>{m.pauses[1].e.frameId='other-frame';},
    m=>{m.network[1].loaderId='other-document';},
    m=>{delete m.pauses[1].e.networkId;},
    m=>{delete m.pauses[1].e.redirectedRequestId;},
    m=>{m.pauses[1].e.requestId=m.pauses[0].e.requestId;},
    m=>{m.pauses[1].e.responseStatusCode=200;},
    m=>{m.network[1].redirectResponse.headers.location=urls[1];},
    m=>{m.network[1].redirectResponse.headers.Location=urls[0];},
    m=>{m.network[1].redirectResponse.fromServiceWorker=true;},
  ]) {
    const input=model();change(input);
    assert.throws(()=>correlate(input),{message:'HTTP provenance model refused'});
  }
});

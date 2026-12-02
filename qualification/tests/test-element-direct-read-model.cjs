'use strict';
const test=require('node:test'), assert=require('node:assert/strict');
const {directRead}=require('./element-direct-read-model.cjs');
const url='https://source.invalid/home', location=url+'#view', dest='https://target.invalid/read';
const frame='main', loader='committed', id='request';
function input(type='Fetch') {
    const snapshot={frame,loader,url,location};
    const req={method:'GET',url:dest};
    return {expected:{url:dest,type},snapshot,current:{...snapshot},
        pause:{frameId:frame,requestId:'pause',networkId:id,resourceType:'XHR',request:{...req}},
        network:[{frameId:frame,requestId:id,loaderId:loader,documentURL:url,type,initiator:{type:'script'},request:{...req}}]};
}

test('a direct read pairs by ID and retains separately observed committed URL and location',()=>{
    for(const type of ['XHR','Fetch']) {
        const m=input(type);
        m.network.unshift({...m.network[0],requestId:'unrelated'});
        assert.deepEqual(directRead(m),{type,frame,committedURL:url,committedLoader:loader,locationURL:location,destination:dest});
        m.network.pop();assert.equal(directRead(m),null);
    }
});

test('the read projection closes on ambiguous or inconsistent provenance',()=>{
    for(const mutate of [
        m=>m.network.push({...m.network[0]}), m=>{m.current.loader='new';},
        m=>{m.current.location=url+'#changed';},m=>{m.snapshot.location=m.current.location=dest+'#view';},
        m=>{m.pause.frameId='child';},m=>{m.network[0].frameId='child';}, m=>{m.pause.resourceType='Fetch';},
        m=>{m.network[0].type='Other';},m=>{m.network[0].loaderId='foreign';},
        m=>{m.network[0].documentURL=location;},m=>{m.network[0].initiator.type='other';},
        m=>{m.pause.request.url=dest+'?other';},m=>{m.network[0].request.url=dest+'?other';},
    ]) {
        const m=input();mutate(m);assert.throws(()=>directRead(m),/model refused/);
    }
});

test('redirects, response events, and writes cannot use the direct read projection',()=>{
    for(const mutate of [
        m=>{m.pause.redirectedRequestId='prior';}, m=>{m.network[0].redirectResponse={status:302};},
        m=>{m.pause.responseStatusCode=200;},m=>{m.pause.responseErrorReason='Failed';},
        m=>{m.pause.request.method='POST';m.network[0].request.method='POST';},
        m=>{m.pause.request.method='OPTIONS';m.network[0].request.method='OPTIONS';},
        m=>{m.pause.request.hasPostData=true;},m=>{m.network[0].request.postData='unexpected';},
    ]) {
        const m=input();mutate(m);assert.throws(()=>directRead(m),/model refused/);
    }
});

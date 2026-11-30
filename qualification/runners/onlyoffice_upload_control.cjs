'use strict';
// Apply guard proposal first. Exercise the installed Fetch.requestPaused handler,
// not fileGate.write with a test-supplied proof. No navigation or HTTP client.
const assert=require('node:assert/strict');
const {fresh}=require('./guest_multi_origin.cjs'), C=require('./guest_seafile_contract.cjs'), O=require('./guest_onlyoffice_contract.cjs');
async function check(kind) {
  const repo='00000000-0000-4000-8000-000000000001', at=C.FILES+'/library/'+repo+'/'+encodeURIComponent(O.LIB)+'/',
    target=C.FILES+'/seafhttp/upload-aj/'+repo, gate=O.fileGate('install','author','upload',repo,'officeeditor@p0.home.arpa');
  const seed=require('./guest_onlyoffice_phase.cjs').codec('seed',Buffer.alloc(0));
  const sep='OfficeTestBoundary', type='multipart/form-data; boundary='+sep;
  const parts=[Buffer.from('--'+sep+'\r\nContent-Disposition: form-data; name="file"; filename="Review.docx"\r\n'+
    'Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n\r\n'),seed,Buffer.from('\r\n--'+sep+'--\r\n')];
  const page={on(){},url:()=>at}, id='one', calls=[]; let paused,enabled=false;
  const cdp={on(event,fn){assert.equal(event,'Fetch.requestPaused');paused=fn;},async send(method,params){
    if(method==='Page.getFrameTree')return {frameTree:{frame:{id:'main'}}};
    if(method==='Fetch.enable'){enabled=true;return;}
    calls.push([method,params.requestId]);}};
  const ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},cookies:async()=>[],routeWebSocket(){},newPage:async()=>page,
    on(){},route(){},newCDPSession:async()=>cdp,pages:()=>[page],close(){}};
  await fresh({newContext:async()=>ctx},[C.AUTH,C.EDGE,C.FILES],C.AUTH,(u,method,t,main,body,proof)=>gate.write({
    main,documentURL:page.url(),url:u.href,method,body,proof}),async()=>{
    assert.ok(enabled);gate.seed(seed);gate.arm('upload');gate.uploadTarget(target);
    const request={url:target+'?ret-json=1',method:'POST',headers:{'Content-Type':type},postDataEntries:parts.map(b=>({bytes:b.toString('base64')}))};
    if(kind==='missing')delete request.postDataEntries;
    if(kind==='truncated')request.postDataEntries.splice(1,1);
    if(kind==='duplicate')request.headers['content-type']=type;
    await paused({requestId:id,request,resourceType:'XHR',frameId:'main'});
  },true);
  assert.deepEqual(calls,[[kind==='complete'?'Fetch.continueRequest':'Fetch.failRequest',id]]);
  if(kind==='complete')gate.done();else assert.throws(()=>gate.done());
}
(async()=>{for(const k of ['complete','missing','truncated','duplicate'])await check(k);console.log('complete paused upload only');})().catch(()=>{process.exitCode=1;});

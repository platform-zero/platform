'use strict';
// Stock Alertmanager v0.34.2 formGroup shape, synthetic original, pinned Chromium.
// No Alertmanager daemon, silences, write paths, identities or lifecycle receipts.
const assert=require('node:assert/strict'),https=require('node:https');
const C=require('../runners/guest_alertmanager_contract.cjs');
const {observeDetail}=require('../runners/guest_alertmanager_phase.cjs');
const {launch,fresh}=require('../runners/guest_multi_origin.cjs');
const {tlsFixture,verifyFixture}=require('./loopback-fixture-tls.cjs');
const host=new URL(C.APP).hostname,id='20000000-0000-4000-8000-000000000001',value='0123456789abcdef';
const w={silenceId:id,silenceCreatedBy:'p0v3-qualification',silenceComment:'Original private synthetic-only qualification '+value,
  silenceStartedAt:'2020-01-01T00:00:00Z',silenceEndsAt:'2100-01-01T00:00:00Z',silenceMatchers:[{name:'case',value,isRegex:false,isEqual:true}]};
const api='/api/v2/silence/'+id;let stage='fixture';
(async()=>{
  const cert=tlsFixture(host);let browser,mode;
  const group=(k,v)=>`<div class="form-group row"><label class="col-2 col-form-label"><b>${k}</b></label><div class="col-10 d-flex align-items-center">${v}</div></div>`;
  const server=https.createServer(cert,(q,r)=>{
    if(q.method==='GET' && q.headers.host===host && q.socket.servername===host){
      if(q.url==='/')return r.writeHead(200,{'content-type':'text/html'}).end('<h1>Silence</h1>'+group('ID',mode==='different-id'?'unrelated':id)+
        group('Created by',w.silenceCreatedBy)+group('Comment',w.silenceComment)+group('State','active')+
        group('Matchers',mode==='unrelated-text'?'case="unrelated"':`case="${value}"`)+
        (mode==='unrelated-text'?`<footer>Earlier selection: case="${value}"</footer>`:''));
      if(q.url===api)return r.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify({id,createdBy:w.silenceCreatedBy,
        comment:w.silenceComment,startsAt:w.silenceStartedAt,endsAt:w.silenceEndsAt,matchers:w.silenceMatchers,status:{state:'active'}}));
    }
    return r.writeHead(404).end();
  });
  try {
    await new Promise((ok,no)=>server.once('error',no).listen(443,'127.0.0.1',ok));await verifyFixture(host,443,cert);
    browser=await launch(process.argv[2],process.argv[3],[C.APP]);
    for(mode of ['original','unrelated-text','different-id']) {
      stage=mode;
      const read=()=>fresh(browser,[C.APP],null,(u,m,t,main)=>main && m==='GET' && !u.search &&
        ((u.pathname==='/' && t==='Document') || (u.pathname===api && ['XHR','Fetch'].includes(t)) || u.pathname==='/favicon.ico'),page=>observeDetail(page,'operator',w));
      if(mode==='original')await read();else await assert.rejects(read,{message:'browser contract refused'});
    }
    console.log('PASS: rendered silence matches labelled fields; unrelated body text and a different ID are refused (fixture only)');
  } finally {if(browser)await browser.close();await new Promise(ok=>server.close(ok));}
})().catch(e=>{console.error('Alertmanager visible detail control failed:',stage,e.code==='ERR_ASSERTION'?'expectation':'observation');process.exitCode=1;});

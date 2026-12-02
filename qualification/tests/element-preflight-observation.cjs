'use strict';
// A normal CORS preflight and read on two synthetic loopback servers, no app routes.
const assert=require('node:assert/strict'),http=require('node:http');
const {chromium}=require(process.argv[2]);
const {fixturePreflight}=require('./element-preflight-model.cjs');
const listen=s=>new Promise((ok,no)=>s.once('error',no).listen(0,'127.0.0.1',()=>ok('http://127.0.0.1:'+s.address().port)));
const close=s=>new Promise(ok=>s.close(()=>ok()));
const deny=process.argv[4]==='preflight-deny';
let step='startup';
const check=(label,ok)=>{if(!ok){step=label;throw Error('check refused');}};
(async()=>{
  const home=http.createServer(), peer=http.createServer();let browser;
  try {
    const a=await listen(home),b=await listen(peer),url=b+'/fixture-cors',hits=[],pending=[],net=[];
    const continued=[];
    let invalid=false, arrivals=0, refusedMethod;
    home.on('request',(_,r)=>r.writeHead(200,{'Content-Type':'text/html'}).end('<title>Fixture</title>'));
    peer.on('request',(q,r)=>{
      arrivals++;
      if(b+q.url!==url||q.headers.origin!==a){r.writeHead(403).end();return;}
      const cors={'Access-Control-Allow-Origin':a};
      if(q.method==='OPTIONS' && q.headers['access-control-request-method']==='GET' &&
          q.headers['access-control-request-headers']==='x-fixture') {
        hits.push(['OPTIONS',[...continued]]);
        r.writeHead(204,{...cors,'Access-Control-Allow-Headers':'x-fixture','Access-Control-Allow-Methods':'GET'}).end();
      } else if(q.method==='GET' && q.headers['x-fixture']==='synthetic') {
        hits.push(['GET',[...continued]]);r.writeHead(200,cors).end('fixture');
      } else r.writeHead(403).end();
    });
    browser=await chromium.launch({executablePath:process.argv[3],headless:true,chromiumSandbox:true,args:['--no-proxy-server','--disable-quic']});
    const context=await browser.newContext({serviceWorkers:'block'});await context.routeWebSocket('**/*',s=>s.close());
    const page=await context.newPage(),cdp=await context.newCDPSession(page);
    await cdp.send('Page.enable');await cdp.send('Network.enable');
    await page.goto(a+'/home',{timeout:8000});
    const committed=(await cdp.send('Page.getFrameTree')).frameTree.frame;
    assert.equal(committed.url,a+'/home');assert.ok(committed.loaderId);
    let current={frame:committed.id,url:committed.url,loader:committed.loaderId,revision:0};
    const gate=fixturePreflight({snapshot:current,destination:url});
    cdp.on('Page.frameNavigated',({frame})=>{
      if(frame.id===committed.id)current={frame:frame.id,url:frame.url,loader:frame.loaderId,revision:current.revision+1};
    });
    cdp.on('Page.navigatedWithinDocument',e=>{
      if(e.frameId===committed.id)current={...current,revision:current.revision+1};
    });
    const fail=e=>cdp.send('Fetch.failRequest',{requestId:e.requestId,errorReason:'BlockedByClient'}).catch(()=>{});
    async function inspect() {
      const paused=pending[continued.length];
      if(!paused||invalid)return;
      const e=paused.event;
      try {
        step='parent-bound '+e.request.method;
        let result;
        try {result=gate.inspect({current,paused,network:net});}
        catch(error) {refusedMethod=e.request.method;throw error;}
        if(!result)return;
        check('early fixture delivery',hits.every(([method])=>result.method==='GET'&&method==='OPTIONS'));
        continued.push(result.method);
        await cdp.send('Fetch.continueRequest',{requestId:e.requestId});
      } catch {invalid=true;await fail(e);}
    }
    cdp.on('Network.requestWillBeSent',event=>{
      if(event.request.url===url && net.length<4) {net.push({event,snapshot:current});void inspect();}
    });
    cdp.on('Fetch.requestPaused',async event=>{
      if(invalid||pending.length>=2||event.request.url!==url||!['GET','OPTIONS'].includes(event.request.method)) {
        invalid=true;await fail(event);return;
      }
      pending.push({event,snapshot:current});void inspect();
    });
    await cdp.send('Fetch.enable',{patterns:[{urlPattern:url,requestStage:'Request'}]});
    step='fixture read';
    const result=await page.evaluate(async ({url,name})=>{
      try {
        const r=await fetch(url,{headers:{[name]:'synthetic'},credentials:'omit',redirect:'error',signal:AbortSignal.timeout(5000)});
        return r.ok?{body:await r.text()}:{response:true};
      } catch(error) {return {error:error.name};}
    },{url,name:deny?'X-Unreviewed':'X-Fixture'});
    if(deny) {
      assert.deepEqual(result,{error:'TypeError'});
      assert.equal(refusedMethod,'OPTIONS');assert.equal(invalid,true);
      assert.equal(arrivals,0);assert.deepEqual(continued,[]);
      console.log('PASS: unreviewed synthetic CORS header refused at the OPTIONS pause; neither request reached the endpoint');
      return;
    }
    assert.deepEqual(result,{body:'fixture'});assert.equal(invalid,false);assert.equal(arrivals,2);
    assert.equal(net.length,2);assert.deepEqual([...continued].sort(),['GET','OPTIONS']);
    assert.deepEqual(hits.map(([method])=>method),['OPTIONS','GET']);
    assert.ok(hits.every(([method,released])=>released.includes(method)));
    console.log('PASS: paired synthetic OPTIONS pause via parent Network request ID, not OPTIONS loader; paired both before fixture receipt');
  }finally{if(browser)await browser.close();await Promise.all([home,peer].map(close));}
})().catch(()=>{console.error(`Synthetic preflight observation refused (${step}); no compatibility claim.`);process.exitCode=1;});

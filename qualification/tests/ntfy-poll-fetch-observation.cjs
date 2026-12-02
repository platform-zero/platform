'use strict';
// Single synthetic same-origin TLS fetch in the bounded loopback harness. No
// shipped ntfy server, held media, genuine token, mailbox or release gate.
const assert=require('node:assert/strict'),https=require('node:https');
const {tlsFixture,verifyFixture}=require('./loopback-fixture-tls.cjs');
const {chromium}=require(process.argv[2]);
const host='poll-fixture.test', syntheticHeader='Bearer loopback-fixture-only';
(async()=>{
  const fixture=tlsFixture(host);let browser,received=0,released=0,failed=false;
  const server=https.createServer(fixture,(req,res)=>{
    const docs={'/fixture':['text/html','<button id="read">Read</button><output></output><script defer src="/reader.js"></script>'],
      '/reader.js':['text/javascript',`document.getElementById('read').onclick=async()=>{
        const r=await fetch('/poll',{headers:{Authorization:${JSON.stringify(syntheticHeader)}},redirect:'error',credentials:'same-origin'});
        document.querySelector('output').textContent=await r.text();
      }`]};
    if(req.method!=='GET'){res.writeHead(405).end();return;}
    if(req.url==='/poll'){
      received++;
      if(req.headers.authorization!==syntheticHeader){res.writeHead(400).end();return;}
      res.writeHead(200,{'Content-Type':'text/plain','Cache-Control':'no-store'}).end('loopback sample');return;
    }
    const doc=docs[req.url];if(!doc){res.writeHead(404).end();return;}
    res.writeHead(200,{'Content-Type':doc[0],'Cache-Control':'no-store'}).end(doc[1]);
  });
  try {
    await new Promise((ok,no)=>server.once('error',no).listen(0,'127.0.0.1',ok));
    const port=server.address().port,origin=`https://${host}:${port}`,url=origin+'/poll';
    await verifyFixture(host,port,fixture);
    browser=await chromium.launch({executablePath:process.argv[3],headless:true,chromiumSandbox:true,
      args:['--disable-quic','--no-proxy-server',`--host-resolver-rules=MAP ${host} 127.0.0.1,MAP * ~NOTFOUND`]});
    const ctx=await browser.newContext({ignoreHTTPSErrors:false,serviceWorkers:'block'});
    await ctx.routeWebSocket('**/*',s=>s.close());
    const page=await ctx.newPage(),cdp=await ctx.newCDPSession(page);
    await cdp.send('Page.enable');await cdp.send('Network.enable');await cdp.send('Debugger.enable',{maxScriptsCacheSize:0});
    await page.goto(origin+'/fixture',{timeout:8000});
    const frame=(await cdp.send('Page.getFrameTree')).frameTree.frame;
    const rows=[];let paused;
    const abort=e=>cdp.send('Fetch.failRequest',{requestId:e.requestId,errorReason:'BlockedByClient'}).catch(()=>{});
    async function match(){
      if(!paused||released||failed)return;
      try {
        const matches=rows.filter(n=>n.requestId===paused.networkId);
        if(!matches.length)return;
        assert.equal(matches.length,1); const [n]=matches;
        assert.equal(n.type,'Fetch');assert.equal(n.frameId,frame.id);assert.equal(n.loaderId,frame.loaderId);
        assert.equal(n.documentURL,origin+'/fixture');assert.equal(n.request.method,'GET');assert.equal(n.redirectResponse,undefined);
        assert.equal(n.initiator.type,'script');assert.equal(n.initiator.stack.callFrames[0].url,origin+'/reader.js');
        assert.equal(paused.resourceType,'XHR');assert.equal(paused.request.method,'GET');assert.equal(paused.frameId,frame.id);
        assert.equal(paused.request.url,url);assert.equal(paused.redirectedRequestId,undefined);
        assert.equal(Object.entries(paused.request.headers).find(([name])=>name.toLowerCase()==='authorization')?.[1],syntheticHeader);
        assert.equal(received,0);released++;
        await cdp.send('Fetch.continueRequest',{requestId:paused.requestId});
      } catch {failed=true;await abort(paused);}
    }
    cdp.on('Network.requestWillBeSent',e=>{if(e.request.url===url&&rows.length<4){rows.push(e);void match();}});
    cdp.on('Fetch.requestPaused',e=>{if(paused||e.request.url!==url){failed=true;void abort(e);return;}paused=e;void match();});
    await cdp.send('Fetch.enable',{patterns:[{urlPattern:url,requestStage:'Request'}]});
    await page.getByRole('button',{name:'Read',exact:true}).click({timeout:8000});
    await page.waitForFunction(()=>document.querySelector('output').textContent==='loopback sample',{},{timeout:8000});
    assert.equal(failed,false);assert.equal(rows.length,1);assert.equal(released,1);assert.equal(received,1);
    console.log('PASS: same-origin script Fetch paused as XHR; matched Network Fetch and script before one synthetic request reached loopback');
  }finally{if(browser)await browser.close();await new Promise(ok=>server.close(()=>ok()));}
})().catch(()=>{console.error('Synthetic ntfy Fetch classification refused; no compatibility claim.');process.exitCode=1;});

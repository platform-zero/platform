// Offline synthetic redirects only. No adopted routes or service I/O.
const assert=require('node:assert/strict');
const http=require('node:http');
const {correlate,pairObservation}=require('./element-http-provenance-model.cjs');
const {chromium}=require(process.argv[2]);
const entryMethod=process.argv[4]==='form-redirect'?'POST':'GET';
const listen=async server=>new Promise((yes,no)=>server.once('error',no).listen(0,'127.0.0.1',()=>yes(server.address().port)));
(async()=>{
 const one=http.createServer(), two=http.createServer(); let browser;
 try {
  const a='http://127.0.0.1:'+await listen(one),b='http://127.0.0.1:'+await listen(two);
  one.on('request',(q,r)=>{if(q.url==='/begin'){
    assert.equal(q.method,entryMethod);r.writeHead(entryMethod==='POST'?303:302,{Location:b+'/middle'}).end();return;
   }
   const markup=entryMethod==='POST'?'<form method="post" action="/begin"><input type="hidden" name="fixture" value="present"><button>Continue</button></form>':'<a href="/begin">Continue</a>';
   r.writeHead(200,{'Content-Type':'text/html'}).end('<a href="#fixture-view">View</a>'+markup);});
  two.on('request',(q,r)=>r.writeHead(302,{Location:a+'/done'}).end());
  browser=await chromium.launch({executablePath:process.argv[3],headless:true,chromiumSandbox:true,args:['--no-proxy-server','--disable-quic']});
  const context=await browser.newContext({serviceWorkers:'block'});
  await context.routeWebSocket('**/*',s=>s.close());
  const page=await context.newPage();const cdp=await context.newCDPSession(page);
  await cdp.send('Page.enable');await cdp.send('Network.enable');
  const tree=await cdp.send('Page.getFrameTree');const root=tree.frameTree.frame.id;
  let latest=null, original=null, forwarded=0, refused=false, within=null;
  const pauses=[], network=[], paired=[], expected=[a+'/home',a+'/begin',b+'/middle',a+'/done'];
  page.setDefaultTimeout(8000); page.setDefaultNavigationTimeout(8000);
  cdp.on('Page.frameNavigated',e=>{if(e.frame.id===root)latest={url:e.frame.url,loader:e.frame.loaderId};});
  cdp.on('Page.navigatedWithinDocument',e=>{if(e.frameId===root)within={url:e.url,committed:latest};});
  const fail=async(requestId)=>cdp.send('Fetch.failRequest',{requestId,errorReason:'BlockedByClient'});
  // The loopback navigation is serialized. Do not forward on the Fetch event
  // alone: wait for the paired Network observation of the same document hop.
  const forward=async()=>{
   const p=pauses[forwarded];
   if(!p||refused)return;
   try {
    const n=pairObservation(root,p.e,network);
    if(!n)return;
    assert.equal(latest,p.prior);
    assert.equal(p.e.request.url,expected[forwarded]);
    paired.push(n);
    if(forwarded===0){
     assert.equal(p.e.request.method,'GET');assert.equal(p.e.redirectedRequestId,undefined);
     assert.equal(n.redirectResponse,undefined);
    } else {
     if(forwarded===1 && entryMethod==='POST')assert.equal(p.e.request.postData,'fixture=present');
     const facts=correlate({frame:root,committed:original,pauses:pauses.slice(1,forwarded+1),network:paired.slice(1,forwarded+1),entryMethod});
     assert.equal(facts.at(-1).destination,expected[forwarded]);
    }
    forwarded++;
    await cdp.send('Fetch.continueRequest',{requestId:p.e.requestId});
   } catch {
    refused=true; await fail(p.e.requestId).catch(()=>{});
   }
  };
  cdp.on('Network.requestWillBeSent',e=>{
   if(e.frameId===root&&e.type==='Document'){network.push(e); void forward();}
  });
  cdp.on('Fetch.requestPaused',e=>{
   if(e.frameId!==root||e.resourceType!=='Document'||refused){void fail(e.requestId).catch(()=>{}); return;}
   pauses.push({e,prior:latest}); void forward();
  });
  await cdp.send('Fetch.enable',{patterns:[{urlPattern:'http://127.0.0.1:*/*',requestStage:'Request'}]});
  await page.goto(a+'/home');original=latest;
  await page.getByRole('link',{name:'View',exact:true}).click();
  await page.waitForURL(a+'/home#fixture-view');
  assert.deepEqual(within,{url:a+'/home#fixture-view',committed:original});
  assert.equal(latest,original);assert.equal(forwarded,1);
  await page.getByRole(entryMethod==='POST'?'button':'link',{name:'Continue'}).click();await page.waitForURL(a+'/done');
  const chain=pauses.slice(1); const linked=paired.slice(1);
  assert.deepEqual(chain.map(({e})=>e.request.url),[a+'/begin',b+'/middle',a+'/done']);
  assert.equal(original.url,a+'/home');assert.ok(chain.every(x=>x.prior.url===original.url&&x.prior.loader===original.loader));
  assert.ok(chain.every(x=>x.e.networkId&&x.e.networkId===chain[0].e.networkId));
  assert.ok(chain.slice(1).every((x,i)=>x.e.redirectedRequestId===chain[i].e.requestId));
  assert.ok(linked.slice(1).every((x,i)=>x.redirectResponse.url===linked[i].request.url));
  assert.equal(latest.url,a+'/done');assert.notEqual(latest.loader,original.loader);
  assert.equal(forwarded,4);assert.equal(refused,false);
  const model={frame:root,committed:original,pauses:chain,network:linked,entryMethod};
  const result=correlate(model);
  assert.deepEqual(result.map(r=>r.redirectFrom),[null,a+'/begin',b+'/middle']);
  assert.ok(result.every(r=>r.committedURL===a+'/home'&&r.committedLoader===original.loader));
  console.log(`PASS: paired Network and Fetch observations before each synthetic ${entryMethod} chain hop was forwarded`);
 }finally{if(browser)await browser.close();await Promise.all([one,two].map(s=>new Promise(ok=>s.close(()=>ok()))));}
})().catch(()=>{console.error('Synthetic provenance experiment refused; no compatibility claim.');process.exitCode=1;});

// Offline synthetic redirects only. No adopted routes or service I/O.
const assert=require('node:assert/strict');
const http=require('node:http');
const {correlate}=require('./element-http-provenance-model.cjs');
const {chromium}=require(process.argv[2]);
const listen=async server=>new Promise((yes,no)=>server.once('error',no).listen(0,'127.0.0.1',()=>yes(server.address().port)));
(async()=>{
 const one=http.createServer(), two=http.createServer(); let browser;
 try {
  const a='http://127.0.0.1:'+await listen(one),b='http://127.0.0.1:'+await listen(two);
  one.on('request',(q,r)=>{if(q.url==='/begin'){r.writeHead(302,{Location:b+'/middle'}).end();return;}
   r.writeHead(200,{'Content-Type':'text/html'}).end('<a href="/begin">Continue</a>');});
  two.on('request',(q,r)=>r.writeHead(302,{Location:a+'/done'}).end());
  browser=await chromium.launch({executablePath:process.argv[3],headless:true,chromiumSandbox:true,args:['--no-proxy-server','--disable-quic']});
  const context=await browser.newContext({serviceWorkers:'block'});
  await context.routeWebSocket('**/*',s=>s.close());
  const page=await context.newPage();const cdp=await context.newCDPSession(page);
  await cdp.send('Page.enable');await cdp.send('Network.enable');
  const tree=await cdp.send('Page.getFrameTree');const root=tree.frameTree.frame.id;
  let latest=null; const pauses=[], network=[];
  cdp.on('Page.frameNavigated',e=>{if(e.frame.id===root)latest={url:e.frame.url,loader:e.frame.loaderId};});
  cdp.on('Network.requestWillBeSent',e=>{if(e.frameId===root&&e.type==='Document')network.push(e);});
  cdp.on('Fetch.requestPaused',async e=>{
   if(e.frameId===root&&e.resourceType==='Document')pauses.push({e,prior:latest});
   try{await cdp.send('Fetch.continueRequest',{requestId:e.requestId});}catch{}
  });
  await cdp.send('Fetch.enable',{patterns:[{urlPattern:'http://127.0.0.1:*/*',requestStage:'Request'}]});
  await page.goto(a+'/home');const original=latest;
  await page.getByRole('link',{name:'Continue'}).click();await page.waitForURL(a+'/done');
  const chain=pauses.slice(1); const linked=network.slice(1);
  assert.deepEqual(chain.map(({e})=>e.request.url),[a+'/begin',b+'/middle',a+'/done']);
  assert.equal(original.url,a+'/home');assert.ok(chain.every(x=>x.prior.url===original.url&&x.prior.loader===original.loader));
  assert.ok(chain.every(x=>x.e.networkId&&x.e.networkId===chain[0].e.networkId));
  assert.ok(chain.slice(1).every((x,i)=>x.e.redirectedRequestId===chain[i].e.requestId));
  assert.ok(linked.slice(1).every((x,i)=>x.redirectResponse.url===linked[i].request.url));
  assert.equal(latest.url,a+'/done');assert.notEqual(latest.loader,original.loader);
  const model={frame:root,committed:original,pauses:chain,network:linked};
  const result=correlate(model);
  assert.deepEqual(result.map(r=>r.redirectFrom),[null,a+'/begin',b+'/middle']);
  assert.ok(result.every(r=>r.committedURL===a+'/home'&&r.committedLoader===original.loader));
  console.log('PASS: the offline model separates the original committed loader from each observed redirect predecessor');
 }finally{if(browser)await browser.close();await Promise.all([one,two].map(s=>new Promise(ok=>s.close(()=>ok()))));}
})().catch(()=>{console.error('Synthetic provenance experiment refused; no compatibility claim.');process.exitCode=1;});

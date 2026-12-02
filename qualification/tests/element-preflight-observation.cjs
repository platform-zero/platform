'use strict';
// A normal CORS preflight and read on two synthetic loopback servers, no app routes.
const assert=require('node:assert/strict'),http=require('node:http');
const {chromium}=require(process.argv[2]);
const listen=s=>new Promise((ok,no)=>s.once('error',no).listen(0,'127.0.0.1',()=>ok('http://127.0.0.1:'+s.address().port)));
const close=s=>new Promise(ok=>s.close(()=>ok()));
let step='startup';
const check=(label,ok)=>{if(!ok){step=label;throw Error('check refused');}};
(async()=>{
  const home=http.createServer(), peer=http.createServer();let browser;
  try {
    const a=await listen(home),b=await listen(peer),url=b+'/fixture-cors',hits=[],pending=[],net=[];
    const continued=[];
    let invalid=false;
    home.on('request',(_,r)=>r.writeHead(200,{'Content-Type':'text/html'}).end('<title>Fixture</title>'));
    peer.on('request',(q,r)=>{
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
    const fail=e=>cdp.send('Fetch.failRequest',{requestId:e.requestId,errorReason:'BlockedByClient'}).catch(()=>{});
    const isParent=n=>n?.frameId===committed.id && n.loaderId===committed.loaderId && n.type==='Fetch' &&
      n.request.method==='GET' && n.request.url===url && n.redirectResponse===undefined;
    async function inspect() {
      const e=pending[continued.length];
      if(!e||invalid)return;
      try {
        const matches=net.filter(n=>n.requestId===e.networkId);
        if(!matches.length)return;
        check('ambiguous pause',matches.length===1);
        const [n]=matches,m=e.request.method;
        check('not the direct request',n.request.method===m && n.redirectResponse===undefined);
        if(m==='GET') {
          check('GET parent identity',e.frameId===committed.id && isParent(n));
          check('GET delivery before gate',hits.every(([method])=>method==='OPTIONS'));
        } else {
          check('OPTIONS type and loader',n.type==='Other' && n.loaderId!==committed.loaderId);
          check('OPTIONS parent identifier',n.initiator.type==='preflight' && !!n.initiator.requestId);
          const parents=net.filter(p=>p.requestId===n.initiator.requestId);
          if(!parents.length){step='waiting for OPTIONS parent';return;}
          check('OPTIONS parent linkage',parents.length===1 && isParent(parents[0]));
          check('OPTIONS delivery before gate',hits.length===0);
        }
        // Valid only for this exact loopback fixture; live transport stays closed.
        continued.push(m);
        await cdp.send('Fetch.continueRequest',{requestId:e.requestId});
      } catch {invalid=true;await fail(e);}
    }
    cdp.on('Network.requestWillBeSent',e=>{
      if(e.request.url===url && net.length<4) {net.push(e);void inspect();}
    });
    cdp.on('Fetch.requestPaused',async e=>{
      if(invalid||pending.length>=2||!e.networkId||e.request.url!==url||!['GET','OPTIONS'].includes(e.request.method)||
         pending.some(p=>p.request.method===e.request.method)||e.redirectedRequestId!==undefined||e.responseStatusCode!==undefined) {
        invalid=true;await fail(e);return;
      }
      pending.push(e);void inspect();
    });
    await cdp.send('Fetch.enable',{patterns:[{urlPattern:url,requestStage:'Request'}]});
    step='fixture read';
    const result=await page.evaluate(async url=>{
      const r=await fetch(url,{headers:{'X-Fixture':'synthetic'},credentials:'omit',redirect:'error',signal:AbortSignal.timeout(5000)});
      if(!r.ok)throw Error();return r.text();
    },url);
    assert.equal(result,'fixture');assert.equal(invalid,false);
    assert.equal(net.length,2);assert.deepEqual([...continued].sort(),['GET','OPTIONS']);
    assert.deepEqual(hits.map(([method])=>method),['OPTIONS','GET']);
    assert.ok(hits.every(([method,released])=>released.includes(method)));
    console.log('PASS: paired synthetic OPTIONS pause via parent Network request ID, not OPTIONS loader; paired both before fixture receipt');
  }finally{if(browser)await browser.close();await Promise.all([home,peer].map(close));}
})().catch(()=>{console.error(`Synthetic preflight observation refused (${step}); no compatibility claim.`);process.exitCode=1;});

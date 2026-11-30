'use strict';
// Exercise the selected context boundary without a browser, socket, product or
// credentials. No preconnect/paused-target mock: these are the *inputs the
// current public route callback actually has*. A URL cannot name a frame.
const assert=require('node:assert/strict');
const {fresh}=require('./guest_multi_origin.cjs');
const O=require('./guest_onlyoffice_contract.cjs'), C=require('./guest_seafile_contract.cjs');
async function inspect() {
  const repo='00000000-0000-4000-8000-000000000001', doc=O.item(repo);
  let rootURL='about:blank',http,ws,ready=false,childResult,socketResult,assetResult,fetchEnabled=false;
  const root={url:()=>rootURL}, page={url:()=>rootURL,mainFrame:()=>root,on(){}};
  const child={parentFrame:()=>root,page:()=>page,url:()=>O.OFFICE+'/web-apps/apps/documenteditor/main/index.html'};
  const ctx={cookies:async()=>[],setDefaultTimeout(){},setDefaultNavigationTimeout(){},routeWebSocket:async(_,h)=>{ws=h;},
    route:async(_,h)=>{http=h;},newPage:async()=>page,on(){},pages:()=>[page],close(){},
    newCDPSession:async()=>({on(){},send:async method=>{if(method==='Fetch.enable') fetchEnabled=true;return {frameTree:{frame:{id:'main'}}};}})};
  const opts={newContext:async o=>{assert.equal(o.ignoreHTTPSErrors,false);assert.equal(o.serviceWorkers,'block');return ctx;}};
  await fresh(opts,[C.AUTH,C.EDGE,C.FILES,O.OFFICE],C.AUTH,()=>true,async()=>{
    ready=Boolean(http && ws && fetchEnabled);rootURL=doc;
    async function route(frame,url,type) {
      let forwarded;await http({request:()=>({frame:()=>frame,url:()=>url,method:()=>'GET',resourceType:()=>type}),
        abort:async()=>{forwarded=false;},continue:async()=>{forwarded=true;}});return forwarded;
    }
    childResult=await route(child,child.url(),'document');assetResult=await route(child,O.OFFICE+'/sdkjs/word/sdk-all.js','script');
    // No test hook indicating an original frame, good Origin or document key.
    await ws({url:()=>'wss://office.p0.home.arpa/doc/one/c/?EIO=4&transport=websocket',
      close:async()=>{socketResult=false;},connectToServer(){socketResult=true;}});
  });
  assert.ok(ready);assert.equal(childResult,false);assert.equal(assetResult,false);assert.equal(socketResult,false);
  return 'office-child-and-websocket-denied-before-forwarding';
}
if(require.main===module) inspect().then(s=>process.stdout.write(s+'\n')).catch(()=>{process.exitCode=1;});
module.exports={inspect};

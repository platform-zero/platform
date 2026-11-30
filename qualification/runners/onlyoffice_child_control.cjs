'use strict';
// No CDP, network, browser or credentials. The SAME control must fail against
// stock fresh and pass against guarded-child.patch on detached source copies.
const assert=require('node:assert/strict');const {fresh}=require('./guest_multi_origin.cjs');
const O=require('./guest_onlyoffice_contract.cjs'), C=require('./guest_seafile_contract.cjs');
const repo='00000000-0000-0000-0000-000000000001',doc=O.item(repo);
const editor=O.OFFICE+'/web-apps/apps/documenteditor/main/index.html',asset=O.OFFICE+'/sdkjs/word/sdk-all.js';
async function decision({opt=true,childURL=editor,covered=true,wss=false,origin=O.OFFICE}) {
  let handler,socket,outcome;const root={url:()=>doc};const page={url:()=>doc,mainFrame:()=>root,on(){}};
  const child={page:()=>page,url:()=>childURL,parentFrame:()=>root};const boundary=O.editorBoundary(repo);boundary.bind(child,'key');
  const ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},cookies:async()=>[],routeWebSocket:(_,h)=>{socket=h;},
    newPage:async()=>page,on(){},route:(_,h)=>{handler=h;},newCDPSession:async()=>({on(){},send:async()=>({frameTree:{frame:{id:'main'}}})}),pages:()=>[page],close(){}};
  const req={url:()=>asset,method:()=>'GET',frame:()=>child,isNavigationRequest:()=>false,resourceType:()=>'script'};
  const ws={url:()=>'wss://office.p0.home.arpa/doc/key/c/?EIO=4&transport=websocket',connectToServer(){outcome='allowed';},close(){outcome='blocked';}};
  try {await fresh({newContext:async()=>ctx},[C.FILES,C.EDGE,C.AUTH,O.OFFICE],C.AUTH,()=>true,async()=>{
    if(wss) await socket(ws);else await handler({request:()=>req,abort:async()=>{outcome='blocked';},continue:async()=>{outcome='allowed';}});
  },opt?{boundary,attachPausedTargets:async()=>({interceptsEveryHop:()=>covered,preconnect:async route=>({route,frame:child,handshakeOrigin:origin})})}:null);
  } catch(e) {if(!wss || outcome!=='blocked') throw e;}
  return outcome;
}
(async()=>{
  assert.equal(await decision({opt:false}),'blocked');assert.equal(await decision({opt:false,wss:true}),'blocked');
  assert.equal(await decision({childURL:O.FILES+'/other'}),'blocked');assert.equal(await decision({covered:false}),'blocked');
  assert.equal(await decision({wss:true,origin:O.FILES}),'blocked');
  assert.equal(await decision({}),'allowed','selected Office child asset blocked');assert.equal(await decision({wss:true}),'allowed');
})().catch(e=>{console.error(e.message);process.exitCode=1;});

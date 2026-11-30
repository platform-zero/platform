'use strict';
// Playwright/CDP external boundary for the v2 source control. No launch, HTTP,
// cookies or listeners. Run the actual driver and app gate, including redirects.
const {run}=require('./qbittorrent_driver.cjs');
const assert=require('node:assert/strict');
const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const receive=async()=>JSON.parse((await lines.next()).value), emit=v=>process.stdout.write(JSON.stringify(v)+'\n');
const APP='https://qbittorrent.p0.home.arpa/',EDGE='https://keycloak-auth.p0.home.arpa',AUTH='https://auth.p0.home.arpa/realms/p0v3/';
const action=AUTH+'login-actions/authenticate?client_id=p0v3-edge&execution=e&tab_id=t&session_code=s';
const login=AUTH+'protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',response_type:'code',state:'nonce',scope:'groups openid email profile',redirect_uri:EDGE+'/oauth2/callback',code_challenge_method:'S256',code_challenge:'a'.repeat(43)});
const cb=EDGE+'/oauth2/callback?code=c&state=nonce';
function chromium(snapshot){return {async newContext(){
 let intercept,permitted,waiter,url,edge=false,local=false,n=0;
 const frame={},select=[],req=(u,m,prior)=>({url:()=>u,method:()=>m,frame:()=>frame,redirectedFrom:()=>prior?.request()??null,isNavigationRequest:()=>true});
 const hop=async(u,m='GET',type='Document',postData)=>{permitted=false;await intercept({requestId:'r',resourceType:type,frameId:'main',request:{url:u,method:m,headers:{},postData}});assert.ok(permitted,'production route rejected test hop');};
 const response=(u,m,status,prior=null,location=null)=>{const r={url:()=>u,status:()=>status,frame:()=>frame,fromServiceWorker:()=>false,headerValue:async()=>location,
  headerValues:async k=>edge?(k==='x-auth-request-user'?[snapshot.subject]:['labowner']):[],request:()=>q}; const q={...req(u,m,prior),response:async()=>r};return r;};
 const notify=r=>{if(waiter && waiter[0](r)){waiter[1](r);waiter=null;}};
 const form={count:async()=>1,waitFor:async()=>{},locator:()=>({waitFor:async()=>{},count:async()=>1,evaluate:async()=>true,click:async()=>{
   await hop(action,'POST');if(++n===1){url=action;return;}
   await hop(cb);const ret=response(cb,'GET',302,null,APP);await hop(APP);edge=true;url=APP;notify(response(APP,'GET',200,ret));}}),
  evaluate:async(_,arg)=>arg?undefined:{doc:url,url:action,method:'post',target:''},innerText:async()=>''};
 const page={url:()=>url,mainFrame:()=>frame,on(){},waitForURL:async u=>assert.equal(url,u),
  goto:async u=>{await hop(u);url=u;if(u===EDGE+'/oauth2/auth')return response(u,'GET',edge?202:401);
   assert.equal(u,APP);if(edge)return response(u,'GET',200);await hop(login);url=login;return response(login,'GET',200,response(u,'GET',302,null,login));},
  locator:()=>form,waitForResponse:pred=>new Promise(resolve=>{waiter=[pred,resolve];}),
  evaluate:async(_,arg)=>{if(arg.path){await hop(APP.slice(0,-1)+arg.path,'GET','Fetch');return {status:local?200:403,body:local?JSON.stringify([snapshot.row]):'Forbidden'};}
   assert.equal(arg.root,url);assert.equal(arg.login,'labowner');assert.equal(arg.password,snapshot.local);
   const u=APP+'api/v2/auth/login';await hop(u,'POST','XHR',new URLSearchParams({username:arg.login,password:arg.password}).toString());local=true;notify(response(u,'POST',204));},
  getByText:(name,{exact})=>{assert.equal(name,snapshot.row.name);assert.ok(exact);return name;},
  getByRole:role=>{assert.equal(role,'row');return {filter:({has})=>{assert.equal(has,snapshot.row.name);return {getByText:pattern=>({click:async()=>select.push(has),and:()=>({first:()=>({waitFor:async()=>{assert.ok(select.length && pattern.test(snapshot.progress));},innerText:async()=>snapshot.progress})})})};}};}};
 return {cookies:async()=>[],routeWebSocket:async()=>{},newPage:async()=>page,pages:()=>[page],on(){},route:async()=>{},close:async()=>{},setDefaultTimeout(){},setDefaultNavigationTimeout(){},newCDPSession:async()=>({
  on:(_,handler)=>{intercept=handler;},send:async method=>{if(method==='Page.getFrameTree')return {frameTree:{frame:{id:'main'}}};if(method==='Fetch.continueRequest')permitted=true;}})};
}};}
(async()=>{const external=await receive();emit(await run(chromium(external),receive,emit));process.exit(0);})().catch(()=>process.exit(1));

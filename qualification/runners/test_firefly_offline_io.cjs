'use strict';
// Playwright external I/O double ONLY. Not in manifest or loadable by the
// appliance admission (requires a pinned installed Playwright distribution).
// Feed document navigation through the real CDP predicate in fresh().
const assert=require('node:assert/strict');
const core='https://firefly.p0.home.arpa', issuer='https://auth.p0.home.arpa/realms/p0v3';
const cb=core+'/oauth2/callback', nonce='8'.repeat(24);
const person=['financeholder','financeoutsider'];
const uuid=n=>'00000000-0000-4000-a000-'+String(n).padStart(12,'0');
exports.chromium={async launch(){let count=0;return {close:async()=>{},newPage:async()=>({goto:async()=>{throw Error('net::ERR_CERT_AUTHORITY_INVALID');},close:async()=>{}}),
 async newContext(){const i=count++;assert.ok(i<2);let url='about:blank',cdpFn,waiter,continued,body,role=i,step=0,active;
 const start=new URL(issuer+'/protocol/openid-connect/auth');start.search=new URLSearchParams({client_id:'firefly-sso',response_type:'code',scope:'email groups openid profile',state:'state',code_challenge_method:'S256',code_challenge:'a'.repeat(43),redirect_uri:cb});
 const action=issuer+'/login-actions/authenticate?client_id=firefly-sso';
 async function hop(to,method='GET'){continued=false;await cdpFn({requestId:'r',request:{url:to,method,headers:{}},resourceType:'Document',frameId:'root'});assert.ok(continued,'CDP refused');url=to;}
 const resp=(status,mime)=>({url:()=>url,status:()=>status,request:()=>({redirectedFrom:()=>null,isNavigationRequest:()=>true,frame:()=>page,method:()=> 'GET'}),headerValue:async()=>mime,json:async()=>({user:uuid(role+2),email:person[role]+'@p0.home.arpa',groups:['finance-web']})});
 const ctx={cookies:async()=>[],pages:()=>[page],close:async()=>{},setDefaultTimeout(){},setDefaultNavigationTimeout(){},routeWebSocket:async()=>{},route:async()=>{},on(){},newPage:async()=>page,
 newCDPSession:async()=>({on(event,fn){cdpFn=fn;},async send(cmd){if(cmd==='Page.getFrameTree')return {frameTree:{frame:{id:'root'}}};if(cmd==='Fetch.continueRequest')continued=true;}})};
 function form(sel){const isPwd=sel==='#kc-form-login';assert.ok(isPwd || sel==='#kc-otp-login-form');
   const f={ownerDocument:{URL:url},action,method:'post',target:'',querySelectorAll(s){return [{name:s.split('"')[1],form:f,getClientRects:()=>[1]}];}};
   return {waitFor:async()=>{},evaluate:async(fn,args)=>fn(f,args),locator:()=>({count:async()=>1,evaluate:async fn=>fn({hasAttribute:()=>false}),async click(){await hop(action,'POST');if(isPwd){assert.equal(step++,0);return;}
     assert.equal(step++,1);await hop(cb+'?code=synthetic&state=state');const r=resp(302,'');assert.ok(waiter.pred(r));waiter.resolve(r);await hop(core+'/');}})};}
 const page={url:()=>url,context:()=>ctx,mainFrame:()=>page,on(){},waitForResponse:pred=>new Promise(resolve=>{waiter={resolve,pred};}),waitForURL:async fn=>{assert.ok(fn(new URL(url)));},
 async goto(to){await hop(to);if(to===core+'/'){await hop(start.href);return;}if(to===core+'/oauth2/userinfo')return resp(200,'application/json');
   const n=to.slice(core.length);assert.ok(['/accounts/show/10','/accounts/show/21','/transactions/show/37'].includes(n));body=[];active=false;
   if(!i && n==='/accounts/show/10'){body=['Private wallet '+nonce,'€87.66','Grocery expense '+nonce];}
   else if(!i && n==='/transactions/show/37'){body=['Private wallet '+nonce,'Grocery expense '+nonce,'Local grocer '+nonce,'-€12.34'];}
   else if(i && n==='/accounts/show/21'){body=['Separate wallet '+nonce,'€50.00'];}else {active=true;body=['Firefly III - 404 Page not found','Firefly III cannot find this page.'];}return resp(active?404:200,'text/html');},
 getByText(text){return {first:()=>({waitFor:async()=>assert.ok(body.includes(text))})};},
 locator(sel){if(sel.startsWith('a[href="/accounts/asset"'))return {first:()=>({waitFor:async()=>assert.ok(active)})};
 if(sel==='body')return {innerText:async()=>'Firefly III'};if(sel.includes('input[name=otp]'))return {waitFor:async()=>assert.equal(step,1)};return form(sel);}};
 return ctx;}};}};

'use strict';
// Actual recovery witness orchestration, with in-memory document/redirect doubles.
// No network, browser binary, session cookie, persistent state or receipts.
const assert=require('node:assert/strict'), test=require('node:test'), fs=require('node:fs'), vm=require('node:vm');
const {createRequire}=require('node:module');
const target=require.resolve('../../../qualification/runners/guest_searxng_nonmember.cjs'), load=createRequire(target);
const shared=load('./guest_multi_origin.cjs');
const A='https://auth.p0.home.arpa/realms/p0v3', E='https://keycloak-auth.p0.home.arpa';
const Q='https://websearch.p0.home.arpa/search?q=otter', S=E+'/oauth2/auth', cb=E+'/oauth2/callback';
const login=entry=>A+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:cb,
 response_type:'code',state:'t:'+entry,code_challenge_method:'S256',code_challenge:'z'.repeat(43),scope:'openid email groups profile'});
const form=A+'/login-actions/authenticate?client_id=p0v3-edge&session_code=f&tab_id=t&execution=e';
const returned=cb+'?'+new URLSearchParams({state:'t:'+S,code:'fixture-code'});
const packet={phase:'restore',pin:'a'.repeat(64),login:'searchvisitor',email:'searchvisitor@p0.home.arpa',
 subject:'22222222-2222-4222-8222-222222222222',owner:'11111111-1111-4111-8111-111111111111'};
// Reuse the production anonymous login predicate; no substitute "page looked like login".
const guestPath=load.resolve('./guest_searxng.cjs'), guest={exports:{}};
vm.runInNewContext(fs.readFileSync(guestPath,'utf8')+'\nmodule.exports.loginPage=loginPage;',
 {module:guest,require:createRequire(guestPath),URL,URLSearchParams});

const action=step=>A+'/login-actions/required-action?client_id=p0v3-edge&tab_id=t&session_code=f&execution='+step;
const mail=A+'/login-actions/action-token?client_id=p0v3-edge&tab_id=t&key=a.b.c';
async function exercise(wrong,first=false) {
 const events=[],active=[]; let contexts=0, step=0;
 const browser={contexts:()=>active};
 async function fresh(b,origins,auth,policy,inspect) {
   assert.equal(active.length,0); const number=++contexts; active.push(number);
   const frame={}; let current, responseListener;
   const allow=(url,method='GET')=>assert.ok(policy(new URL(url),method,'Document',true));
   function reply(url,status,from=null,method='GET',location=null) {
     const req={url:()=>url,method:()=>method,frame:()=>frame,isNavigationRequest:()=>true,redirectedFrom:()=>from,
       response:async()=>resp,sizes:async()=>({responseBodySize:0})};
     const resp={request:()=>req,url:()=>url,status:()=>status,frame:()=>frame,fromServiceWorker:()=>false,headerValue:async()=>location,
       headerValues:async key=>{events.push(key);return ({'x-auth-request-user':[wrong?packet.owner:packet.subject],
         'x-auth-request-preferred-username':[packet.login],'x-auth-request-email':[packet.email],'x-auth-request-groups':[]})[key];},
       allHeaders:async()=>({'content-length':'0'}),finished:async()=>null,body:async()=>Buffer.alloc(0)};
     return resp;
   }
   function callback(url,method) {
     allow(returned);allow(S);current=S;
     const predecessor=reply(url,302,null,method,returned), cbResp=reply(returned,302,predecessor.request(),'GET',S);
     responseListener(reply(S,202,cbResp.request()));
   }
   const loc={waitFor:async()=>{},inputValue:async()=>'',evaluate:async()=>current?.includes('required-action')?current:form,
     count:async()=>0,locator:()=>loc,allInnerTexts:async()=>['Email has been sent to your address '+packet.email+'.'],
     getAttribute:async k=>k==='id'?(current.includes('UPDATE_PASSWORD')?'kc-passwd-update-form':'kc-totp-settings-form'):current+'&mode=manual',
     click:async()=>{current+='&mode=manual';allow(current);},innerText:async()=>'S'.repeat(32)};
   const page={mainFrame:()=>frame,url:()=>current,locator:()=>loc,getByText:()=>loc,getByRole:()=>loc,
     goto:async url=>{
       allow(url); if (url===mail) {callback(url,'GET'); return;}
       events.push([number,url===Q?'query':'start'].join(':'));
       if (number===1 && url===Q) {current=Q;return reply(Q,403);}
       assert.equal(url,number===1?E+'/oauth2/start?rd='+encodeURIComponent(S):Q);
       current=login(number===1?S:Q); allow(current);
       return reply(current,200,reply(url,302,null,'GET',current).request());
     },
     waitForResponse:pred=>new Promise(resolve=>{responseListener=r=>{assert.ok(pred(r));resolve(r);};}),
     waitForURL:async url=>typeof url==='function'?assert.ok(url(new URL(current))):assert.equal(current,url),
     submit(sel,doc,ok,fields,arm) {
       assert.equal(number,1);assert.equal(current,doc);const url=current.includes('required-action')?current.split('&mode=')[0]:form;
       assert.ok(ok(url));arm(url);allow(url,'POST');
       if (sel==='#kc-form-login') {assert.equal(fields.username,packet.login);current=first?action('UPDATE_PASSWORD'):form;if(first)allow(current);return;}
       if (sel==='#kc-passwd-update-form') {assert.equal(fields['password-new'],fields['password-confirm']);current=action('CONFIGURE_TOTP');allow(current);return;}
       if (sel==='#kc-totp-settings-form') {assert.equal(fields.totp,'000000');current=action('VERIFY_EMAIL');allow(current);return;}
       assert.equal(sel,'#kc-otp-login-form'); callback(form,'POST');
     }};
   try { await inspect(page); } finally {active.pop();}
 }
 const mod={exports:{}}; vm.runInNewContext(fs.readFileSync(target,'utf8'),{module:mod,URL,URLSearchParams,
   require:k=>k==='./guest_multi_origin.cjs'?{...shared,fresh,nativeSubmit:(p,...args)=>p.submit(...args)}:load(k)});
 const replies=[{...packet,phase:first?'install':'restore'},{value:'f'.repeat(64)},...(first?[{value:'e'.repeat(64)}]:[]),
   {value:'000000'},...(first?[{value:mail}]:[])];
 const result=mod.exports.witness(browser,async()=>replies[step++],msg=>events.push(msg.grant),guest.exports.loginPage);
 if (wrong) {await assert.rejects(result,{message:'browser contract refused'});assert.equal(contexts,1);assert.ok(!events.includes('1:query'));}
 else {assert.equal((await result).search,'direct-empty-403');assert.equal(contexts,2);
   assert.deepEqual(events,['1:start',...(first?['temporary-password','change-password','enroll-totp','redeem-mail']:['enrolled-password','original-otp']),
     'x-auth-request-user','x-auth-request-preferred-username',
     'x-auth-request-email','x-auth-request-groups','1:query','2:query']);}
 assert.equal(active.length,0);
}
test('install: both native action forms, one issuer redemption, checked gateway and separate anonymous login',()=>exercise(false,true));
test('recovery: verified gateway, direct search refusal, then a separate anonymous login',()=>exercise(false));
test('owner subject in gateway reply stops before visiting search',()=>exercise(true));

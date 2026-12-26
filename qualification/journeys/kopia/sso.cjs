'use strict';
const assert=require('node:assert/strict');
const {writeFileSync}=require('node:fs'), {join}=require('node:path');
const {launch,credential,origin,issuer:auth,gateway}=require('../../journey_core/browser.cjs');
const {login,returningLogin,deniedNavigation}=require('../../journey_core/gateway.cjs');
const {accountPage,logout,operatorProfile}=require('../keycloak/web.cjs');
const host=origin('kopia');
let stage='browser';
async function receipt(p){const r=await p.goto(host+'/receipt');assert.equal(r.status(),200);return r.json();}
async function run(grant=null,commission=false){const b=await launch(host);try{
 const signin=grant?returningLogin(grant):login;
 const enrolled={},denied={};stage='cold operator login';const p=await signin(b,host+'/','owner',false,enrolled);
 await p.getByRole('heading',{name:'Kopia repository verification'}).waitFor();
 assert.deepEqual(await receipt(p),grant?.previous?{status:'verified',verification:grant.previous}:{status:'none'});
 stage='verification action';await p.goto(host+'/');
 const ack=p.waitForResponse(r=>r.url()===host+'/verify'&&r.request().method()==='POST'&&r.request().isNavigationRequest()&&r.request().frame()===p.mainFrame());
 const guard=require('../../journey_core/progress.cjs'),op=guard.journey('kopia.verify-repository');
 await op('verify',()=>p.getByRole('button',{name:'Verify repository',exact:true}).click());
 const accepted=await ack;assert.equal(accepted.status(),202);const pending=await accepted.json();
 assert.equal(pending.status,'pending');assert.match(pending.verification,/^[a-f0-9]{32}$/);
 const c=await b.newContext({viewport:{width:1450,height:950},serviceWorkers:'block'});
 await c.route('**/*',r=>[host,auth,gateway].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
 if(grant)assert.notEqual(pending.verification,grant.previous);
 stage='issuer-only return';const id=grant?grant.owner:credential('owner','issuer');
 const consoleState=grant?{password:enrolled.password,secret:enrolled.secret,lastCode:enrolled.lastCode,singleLogin:true}:enrolled;
 const a=await accountPage(c,id,consoleState,false,operatorProfile('backup',id));
 if(grant)assert.equal(a.subject,grant.owner.subject);
 const q=await c.newPage();let callback=0,posts=0,pkce=false;
 q.on('response',r=>{const u=new URL(r.url());if(u.origin===gateway&&u.pathname==='/oauth2/callback'&&u.searchParams.has('code'))callback=r.status();});
 q.on('request',r=>{const u=new URL(r.url());if(u.origin===auth&&u.pathname.endsWith('/openid-connect/auth')){const s=u.searchParams;pkce||=s.get('client_id')==='p0v3-edge'&&s.get('code_challenge_method')==='S256'&&s.get('redirect_uri')===gateway+'/oauth2/callback';}if(u.origin===auth&&r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))posts++;});
 assert(!(await c.cookies(host)).some(x=>x.name==='_p0v3_edge'));
 await q.goto(host+'/');await q.getByRole('heading',{name:'Kopia repository verification'}).waitFor();assert(pkce&&[302,303].includes(callback)&&posts===0);
 stage='independent receipt';let polls=0;
 const got=await op.read('receipt',()=>receipt(q),row=>{
   assert.equal(row.verification,pending.verification);
   if(row.status==='verified')return false;
   assert.equal(row.status,'pending');assert(++polls<guard.polls(40));return true;
 },()=>q.waitForTimeout(500));
 assert.deepEqual(got,{verification:pending.verification,status:'verified'});
 await require('../../journey_core/review.cjs')(q,host);
 stage='ungrouped denial';const outsider=await signin(b,host+'/','outsider',true,denied);
 await op('denial',()=>deniedNavigation(outsider,host+'/receipt'));
 assert.equal(await outsider.evaluate(async()=>(await fetch('/verify',{method:'POST',body:new URLSearchParams(),redirect:'manual'})).status),403);
 await outsider.context().close();assert.deepEqual(await receipt(q),got);
 stage='independent sign-outs';await op('logout',()=>logout(a.page));op.finish();assert.deepEqual(await receipt(q),got);
 await q.goto(gateway+'/oauth2/sign_out');assert(!(await c.cookies(host)).some(x=>x.name==='_p0v3_edge'));
 await q.goto(host+'/');await q.locator('#username').waitFor();assert.equal(new URL(q.url()).origin,auth);
 writeFileSync(join(process.env.PW_SITE,'kopia-receipt-id'),got.verification+'\n',{flag:'wx',mode:0o600});
 if(commission){
   const actors={};
   for(const [role,state] of [['owner',enrolled],['outsider',denied]]){
     const {user}=credential(role,'issuer');
     assert.equal(user,role==='owner'?'backupoperator':'backupdenied');
     actors[role]={user,password:state.password,secret:state.secret.replace(/\s/g,'').toUpperCase()};
   }
   actors.owner.subject=a.subject;
   writeFileSync(join(process.env.PW_SITE,'enrolled.json'),JSON.stringify(actors),{flag:'wx',mode:0o600});
 }
 console.log(JSON.stringify({journey:'kopia-scoped-verification',verification:got.verification,subject:a.subject,verified:true,operatorCallback:callback,warmNoPassword:true,excludedRead:403,excludedVerify:403,separateSignOuts:true}));
 }finally{await b.close();}}
module.exports={run};
if(require.main===module)run().catch(e=>{console.error('Kopia SSO failed:',stage,e.name,String(e.stack).match(/(?:sso|gateway|web|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

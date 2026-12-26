'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {launch,credential,issuerStep,returningStep,issuer:auth,origin,gateway}=require('../../journey_core/browser.cjs');
const {login,deniedNavigation}=require('../../journey_core/gateway.cjs');
const {identity,mailbox}=require('../../journey_core/fixtures.cjs');
const app=origin('prometheus');
const account=auth+'/realms/p0v3/account/', entry=app+'/query';let stage='start';
async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1450,height:950}});await c.route('**/*',r=>[auth,gateway,app].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
function operatorProfile(cast,id) {
 const variant=process.env.PW_CASE_ROSTER||'original';
 if(variant==='original') return {role:'owner',email:identity.ownerEmail};
 assert(['identity','backup','guard'].includes(cast));assert.equal(variant,'op-'+cast);
 const name=cast+'operator';assert.equal(id.user,name);return {role:'owner',email:mailbox(name)};
}
async function accountPage(c,id,state,first,{role='owner',email=identity.ownerEmail}={}){const p=await c.newPage();p.setDefaultTimeout(supervision.limit(12000));p.setDefaultNavigationTimeout(supervision.limit(45000));
 let profile,emailLink=false,passwordForm=false,otpForm=false;
 p.on('request',r=>{const u=new URL(r.url());
   if(u.origin!==auth||!u.pathname.endsWith('/login-actions/authenticate')||r.method()!=='POST')return;
   const fields=new URLSearchParams(r.postData()||'');
   passwordForm ||= fields.has('password'); otpForm ||= fields.has('otp');
 });
 p.on('response',async r=>{const u=new URL(r.url());if(u.origin!==auth)return;
    if(u.pathname.endsWith('/login-actions/action-token')&&[200,302,303].includes(r.status()))emailLink=true;
    if(u.pathname.replace(/\/$/,'')==='/realms/p0v3/account'&&r.ok()&&(r.headers()['content-type']||'').includes('application/json')){
       try{const v=await r.json();if(v.username===id.user)profile={id:v.id,email:v.email,verified:v.emailVerified};}catch{} }
 });await p.goto(account);
 let started=false;
 for(let i=0;i<supervision.polls(170);i++){
   const u=new URL(p.url());assert.equal(u.origin,auth);
   if(u.pathname.startsWith('/realms/p0v3/account')){
     if(profile&&await p.getByRole('heading',{name:/personal info/i}).first().isVisible())break;
     const sign=p.getByRole('button',{name:'Sign in',exact:true});if(!started&&await sign.isVisible()){started=true;await sign.click();}
   }else{
     if(first)await issuerStep(p,role,id,state,app);
     else await returningStep(p,id.user,state);
   }
   await p.waitForTimeout(250);
 }
 console.log('console controls',first?'enroll':'return',JSON.stringify({profile:!!profile,id:!!profile?.id,verified:profile?.verified===true,emailLink,passwordForm,otpForm,rotated:!!state.password,configured:!!state.secret}));
 assert(profile&&profile.verified===true&&profile.email===email);assert.match(profile.id,/^[a-f0-9-]{36}$/);
 assert(state.password&&state.secret&&passwordForm&&(first?emailLink:otpForm&&!emailLink));assert(await p.getByRole('heading',{name:/personal info/i}).first().isVisible());
 return {page:p,subject:profile.id};}
// The issuer sets its session cookie on the realm path, not the origin root.
async function issuerSession(c){return (await c.cookies(account)).some(cookie=>cookie.name==='KEYCLOAK_SESSION');}
async function logout(p){stage='native account sign out';assert(await issuerSession(p.context()));await p.getByTestId('options-toggle').click();const logout=p.getByText('Sign out',{exact:true});
 await Promise.all([p.waitForRequest(r=>{const u=new URL(r.url());return u.origin===auth&&u.pathname.endsWith('/protocol/openid-connect/logout');}),logout.click()]);
 let confirmed=false;
 for(let i=0;i<supervision.polls(60);i++){if(!await issuerSession(p.context()))return;
   const confirm=p.getByRole('button',{name:/^(log|sign) out$/i});if(!confirmed&&await confirm.isVisible()){confirmed=true;await confirm.click();}await p.waitForTimeout(200);}
 throw Error('issuer session remained');}
async function consumerQuery(q){
 const expression='process_cpu_seconds_total{job="prometheus",instance="prometheus:9090"}';
 const url=app+'/api/v1/query?'+new URLSearchParams({query:expression});
 const r=await q.goto(url);assert.equal(r.status(),200);const {status,data}=await r.json(), [series]=data.result;
 assert.equal(status,'success');assert.equal(data.resultType,'vector');assert.equal(data.result.length,1);
 assert.deepEqual(series.metric,{__name__:'process_cpu_seconds_total',job:'prometheus',instance:'prometheus:9090'});assert(Number.isFinite(+series.value[1]));
 return url;
}
// First use is confined to the explicit commissioning client. On later runs
// the original account subject must match before following the SSO callback.
async function gatewayRead(browser,id,state,first){
 const c=await context(browser);
 const {subject}=await accountPage(c,id,state,first,{email:mailbox(id.user)});
 if(first)state.subject=subject;
 else {assert.equal(subject,id.subject);assert(state.submitted&&state.otpSubmitted);}
 return (await require('./consumer.cjs').returnToConsumer(c)).page;
}
async function gatewayRun(signin,witness){
 const b=await launch(app);
 try{
   const owner=await signin(b,entry,'owner');
   const url=await consumerQuery(owner);
   const excluded=await signin(b,entry,'outsider',true);
   await deniedNavigation(excluded,url);
   await witness(owner,excluded);
 }finally{await b.close();}
}
async function run(){const b=await launch(app);try{
 const step=supervision.journey('keycloak.return-to-consumer');
 const id=credential('owner','issuer'),state={};stage='first-use console';const c=await context(b),first=await step('enroll',()=>accountPage(c,id,state,true,operatorProfile('identity',id)));
 await step('logout',()=>logout(first.page));await c.close();stage='fresh password + TOTP';const d=await context(b),second=await step('login',()=>accountPage(d,id,state,false,operatorProfile('identity',id)));assert.equal(first.subject,second.subject);
 await require('../../journey_core/review.cjs')(second.page,auth);
 stage='protected app via SSO';
 const {page:q,gatewayCallback,issuerPasswordPosts}=await step('consumer',()=>require('./consumer.cjs').returnToConsumer(d));
 let generated={};if(process.env.PW_ISSUER_GENERATED==='1'){
   stage='real consumer query';const url=await consumerQuery(q);
   stage='independent relying-party denial';const excluded=await login(b,entry,'outsider',true);await deniedNavigation(excluded,url);await excluded.context().close();
   generated={gatewayCallback,issuerPasswordPosts,consumerSelfScrape:true,ungroupedQuery:403};
 }
 await step('end-session',()=>logout(second.page));step.finish();
 stage='end protected app gateway session';await q.goto(gateway+'/oauth2/sign_out');assert(!(await d.cookies(app)).some(c=>c.name==='_p0v3_edge'));
 stage='protected app prompts again';await q.goto(entry);await q.locator('#username').waitFor();assert.equal(new URL(q.url()).origin,auth);assert(!(await q.getByRole('button',{name:'Execute',exact:true}).isVisible()));
 console.log(JSON.stringify({journey:'keycloak-account',subject:first.subject,verifiedMail:true,returningTotp:true,gatewayReprompt:true,...generated}));
 }finally{await b.close();}}
// Ordinary application members need no account-console role to end their issuer
// session. Use the shipped confirmation page, not cookie deletion or an admin API.
async function clientLogout(context,clientId){
 assert(['sogo-web','seafile-web','qbittorrent-web','p0v3-edge','grafana-web'].includes(clientId));
 const live=()=>issuerSession(context);
 assert(await live());const p=await context.newPage();p.setDefaultTimeout(supervision.limit(16000));
 try{
  const response=await p.goto(auth+'/realms/p0v3/protocol/openid-connect/logout?client_id='+clientId);
  assert(response?.ok());assert.equal(new URL(p.url()).origin,auth);
  await p.locator('#kc-logout').click();
  for(let i=0;i<supervision.polls(60)&&await live();i++)await p.waitForTimeout(200);
  assert.equal(await live(),false,'issuer session remained');
 }finally{await p.close();}
}
module.exports={accountPage,context,issuerSession,logout,operatorProfile,clientLogout,gatewayRead,gatewayRun};
if(require.main===module)run().catch(e=>{console.error('Keycloak failed:',stage,e.name,String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

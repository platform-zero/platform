'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {launch,credential,issuerStep,origin:route,issuer}=require('../../journey_core/browser.cjs'),{login}=require('../../journey_core/gateway.cjs');
const {readFileSync}=require('node:fs'), {join}=require('node:path');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {returningStep}=require('../../journey_core/identity.cjs');
const origin=route('notebooks');let stage='start';
const {fixture,mailbox}=require('../../journey_core/fixtures.cjs');
const roles=fixture('jupyterhub');
const states={'member-a':{},'member-b':{},outsider:{}};
let returning;
function bindReturning(grant){
 assert(!returning&&!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
 for(const [role,name] of Object.entries(roles)){
  const actor=grant[role];assert.equal(actor.user,name);
  states[role]={password:actor.password,secret:actor.secret,singleLogin:true};
 }
 returning=grant;
}
function principal(role){return returning?returning[role]:credential(role,'issuer');}
async function ssoHome(b,role,c=null,{warm=false}={}){
 if(!c){c=await b.newContext({serviceWorkers:'block'});await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());}
 const p=await c.newPage(),id=principal(role);p.setDefaultTimeout(supervision.limit(20000));let pkce=false,callback=0,posts=0;const nav=[];
 p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin===issuer&&u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='notebooks-hub'&&q.get('redirect_uri')===origin+'/hub/p0-oidc/callback'&&q.get('code_challenge_method')==='S256'&&q.get('response_type')==='code'&&!!q.get('nonce')&&!!q.get('state');if(u.origin===issuer&&u.pathname.includes('/login-actions/')&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))posts++;});
 p.on('response',r=>{const u=new URL(r.url());if(u.origin===origin&&r.request().isNavigationRequest())nav.push([['/hub/home','/hub/login','/hub/p0-oidc/login','/hub/p0-oidc/callback'].includes(u.pathname)?u.pathname:'other',r.status()]);if(u.origin===origin&&u.pathname==='/hub/p0-oidc/callback'&&u.searchParams.has('code'))callback=r.status();});
 await p.goto(origin+'/hub/home');
 for(let i=0;i<supervision.polls(300);i++){const u=new URL(p.url());
   if(u.origin===origin&&(u.pathname==='/hub/home'||callback>=400||nav.at(-1)?.[1]>=400))break;
   if(u.origin===issuer){if(warm)assert(!(await p.locator('#password').isVisible()));else if(returning)await returningStep(p,id.user,states[role]);else await issuerStep(p,role,id,states[role],origin);}
   await p.waitForTimeout(250);
 }
 console.error('Hub OIDC',role,JSON.stringify({pkce,callback,posts,warm,nav:nav.slice(-8)}));
 assert(pkce&&[302,303].includes(callback)&&(warm?posts===0:posts>0));
 if(returning&&!warm)assert(posts===1&&states[role].submitted&&states[role].otpSubmitted);
 await p.waitForURL(u=>u.origin===origin&&u.pathname==='/hub/home');await p.getByText(roles[role],{exact:true}).first().waitFor();return p;
}
async function home(b,role){if(process.env.PW_HUB_MODE==='sso')return ssoHome(b,role);const id=credential(role,'native');let p;
 if(process.env.PW_HUB_MODE==='direct'){
   const c=await b.newContext({serviceWorkers:'block'});await c.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
   p=await c.newPage();p.setDefaultTimeout(supervision.limit(20000));await p.goto(origin+'/hub/login');
 } else p=await login(b,origin+'/hub/login',role);
 await p.locator('input[name=username]').fill(id.user);await p.locator('input[name=password]').fill(id.password);await p.locator('form button[type=submit],form input[type=submit]').click();
 await p.waitForURL(u=>u.origin===origin&&u.pathname==='/hub/home');await p.getByText(id.user,{exact:true}).first().waitFor();return p;}
async function submitSpawn(p){await p.getByRole('button',{name:/start my server/i}).click();await p.getByText('Start your assigned notebook server.').waitFor();await p.locator('form#spawn_form [type=submit],form#spawn_form button').first().click();}
async function start(p,user){const nav=[];let authorized=false;p.on('response',r=>{const u=new URL(r.url());if(r.request().isNavigationRequest()&&u.origin===origin&&/^\/(hub|user)\/[a-zA-Z0-9_/-]+$/.test(u.pathname))nav.push([u.pathname,r.status()]);});
 await submitSpawn(p);try{for(let i=0;i<supervision.polls(120);i++){
   if(new URL(p.url()).pathname.startsWith('/user/'+user+'/lab'))break;
   if(new URL(p.url()).pathname==='/hub/api/oauth2/authorize'){
     const consent=p.getByRole('button',{name:/authorize/i});
     if(!authorized&&await consent.isVisible()){
       assert.equal(new URL(p.url()).origin,origin);
       authorized=true;await consent.click();
     }
   }
   await p.waitForTimeout(750);
 }assert(new URL(p.url()).pathname.startsWith('/user/'+user+'/lab'));await p.locator('.jp-DirListing-content').waitFor({timeout:supervision.limit(65000)});
 }catch(e){console.error('Workspace navigation',JSON.stringify(nav.slice(-8)));throw e;}}
async function controlsReady(p){
 // Stock Hub sets this after its asynchronous RequireJS callback binds the controls.
 await p.waitForFunction(()=>window._jupyterhub_page_loaded===true,null,{timeout:supervision.limit(45000)});
}
async function stop(p){
 await p.goto(origin+'/hub/home',{waitUntil:'domcontentloaded',timeout:supervision.limit(45000)});
 await controlsReady(p);
 // The Hub's worker-control request itself has a 45s deadline. Wait for its
 // acknowledgement and the UI transition; never issue another stop on timeout.
 const button=p.getByRole('button',{name:/stop my server/i}).or(p.getByRole('link',{name:/stop my server/i}));
 await button.waitFor();
 const [ack]=await Promise.all([
  p.waitForResponse(r=>new URL(r.url()).origin===origin&&r.request().method()==='DELETE',{timeout:supervision.limit(60000)}),
  button.click(),
 ]);
 assert([202,204].includes(ack.status()));
 await p.getByRole('button',{name:/start my server/i}).waitFor({timeout:supervision.limit(60000)});
}
async function denySpawn(p){
 const [refusal]=await Promise.all([
  p.waitForResponse(r=>{const u=new URL(r.url());return u.origin===origin&&u.pathname.startsWith('/hub/spawn')&&r.status()===403;},{timeout:supervision.limit(60000)}),
  submitSpawn(p),
 ]);
 await p.getByText(/no allocated notebook for this principal/i).first().waitFor();
 return refusal.status();
}
async function upload(p,name,body){const picker=p.waitForEvent('filechooser');await p.getByRole('button',{name:/upload files/i}).click();await(await picker).setFiles({name,mimeType:'text/plain',buffer:Buffer.from(body)});await p.locator('.jp-DirListing-itemText').getByText(name,{exact:true}).or(p.locator('.jp-DirListing-itemText').filter({hasText:name})).first().waitFor();}
async function open(p,name,body){await p.locator('.jp-DirListing-itemText').filter({hasText:name}).dblclick();await p.locator('.jp-FileEditor .cm-content').getByText(body,{exact:true}).waitFor();}
async function ssoControls(b, verify){
 const c=await b.newContext({serviceWorkers:'block',viewport:{width:1450,height:950}});
 await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
 try{
   const role='member-a', id=principal(role), hubSession=async()=> (await c.cookies(origin+'/hub/home')).some(x=>x.name==='__Host-jupyterhub-hub-login');
   const state=states[role];
   const consoleState=returning?{password:state.password,secret:state.secret,lastCode:state.lastCode,singleLogin:true}:state;
   const a=await accountPage(c,id,consoleState,false,{role,email:mailbox(id.user)});
   assert.equal(a.subject,returning?id.subject:readFileSync(join(process.env.PW_SITE,'hub-subject'),'utf8').trim());assert(!(await hubSession()));
   const p=await ssoHome(b,role,c,{warm:true});assert(await hubSession());await verify(p);
   stage='issuer sign-out';await logout(a.page);
   await p.goto(origin+'/hub/home');await p.getByText('alice',{exact:true}).first().waitFor();assert(await hubSession());
   const noPassword=await p.evaluate(async()=> (await fetch('/hub/login',{method:'POST',body:new URLSearchParams()})).status);assert.equal(noPassword,403);
   stage='Hub sign-out and re-challenge';await p.goto(origin+'/hub/logout');assert(!(await hubSession()));
   await p.goto(origin+'/hub/home');await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
   return {subject:a.subject,returnedAllocation:'alice',nativePasswordStatus:noPassword,separateSignOuts:true};
 }finally{await c.close();}
}
async function run(n=randomBytes(6).toString('hex')){assert.match(n,/^[a-f0-9]{12}$/);const b=await launch(origin),name='field-'+n+'.txt',body='Field notes '+n,other='second-'+n+'.txt';try{
 const step=require('../../journey_core/progress.cjs').journey('jupyterhub.isolate-workspace');
 stage='Alice login';const a=await home(b,'member-a');stage='start Alice';await step('spawn',()=>start(a,'alice'));stage='Alice saves';await step('upload',()=>upload(a,name,body));await open(a,name,body);
 stage='stop Alice';await step('stop',()=>stop(a));stage='restart Alice';await step('restart',()=>start(a,'alice'));stage='fresh editor';await step('reopen',()=>open(a,name,body));
 stage='Bob login';const bob=await home(b,'member-b');stage='start Bob';await step('peer',()=>start(bob,'bob'));stage='separate homes';await upload(bob,other,'Bob notes '+n);
 assert.equal(await bob.locator('.jp-DirListing-itemText').filter({hasText:name}).count(),0);
 // Same relative path, different bytes. Read both through their own fresh file editors.
 await upload(bob,name,'Separate Bob copy '+n);await open(bob,name,'Separate Bob copy '+n);
 await a.goto(origin+'/user/alice/lab');await open(a,name,body);assert.equal(await a.locator('.jp-DirListing-itemText').filter({hasText:other}).count(),0);
 await require('../../journey_core/review.cjs')(a,origin);
 stage='unallocated login';const outsider=await home(b,'outsider');stage='unallocated start';await step('denial',()=>denySpawn(outsider));step.finish();
 stage='clean stops';await stop(bob);await stop(a);
 let returnProof={};if(process.env.PW_HUB_MODE==='sso'){
   stage='warm return and separate sign-outs';returnProof=await ssoControls(b,async p=>{await start(p,'alice');await open(p,name,body);await stop(p);});
 }
 console.log(JSON.stringify({journey:'jupyterhub-private-workspace',mode:process.env.PW_HUB_MODE,file:name,originalReopened:true,distinctSameNameFiles:true,unallocated:403,...returnProof}));
}finally{await b.close();}}
module.exports={origin,home,start,stop,submitSpawn,denySpawn,ssoHome,states,roles,controlsReady,bindReturning,run};
if(require.main===module)run().catch(e=>{console.error('Hub failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

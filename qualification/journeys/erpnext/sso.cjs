'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {credential,origin,issuer,gateway:gate}=require('../../journey_core/browser.cjs');
const {login,returningLogin}=require('../../journey_core/gateway.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const desk=origin('erp');
const callback='/api/method/frappe.integrations.p0_desk.finish';
const ownerName=require('node:fs').readFileSync(require('node:path').join(process.env.PW_SITE,'erp-owner-name'),'ascii').trim();
const separate=process.env.PW_CASE_ROSTER==='desk-customer-writer';
const {fixture,mailbox,identity}=require('../../journey_core/fixtures.cjs');
const actors=fixture('erpnext');
assert(ownerName===mailbox(actors.writer)||(!separate&&ownerName===identity.ownerEmail));
const localUser=role=>role==='owner'?ownerName:mailbox(actors.excluded);
let account;
async function enter(page,role){
 const called=r=>{const u=new URL(r.url());return u.origin===issuer&&u.pathname.endsWith('/protocol/openid-connect/auth')&&u.searchParams.get('client_id')==='erp-desk';};
 const returned=r=>{const u=new URL(r.url());return u.origin===desk&&u.pathname===callback&&u.searchParams.has('code');};
 const [authorization,reply]=await Promise.all([page.waitForRequest(called),page.waitForResponse(returned),page.getByRole('link',{name:'Sign in with site account'}).click()]);
 const params=new URL(authorization.url()).searchParams;
 assert.equal(params.get('code_challenge_method'),'S256');assert(params.has('code_challenge')&&params.has('state')&&params.has('nonce'));assert.equal(params.get('redirect_uri'),desk+callback);
 if(![302,303].includes(reply.status()))throw Error('Desk callback refused: '+reply.status());
 await page.waitForFunction(user=>window.frappe?.session?.user===user,localUser(role),{timeout:supervision.limit(35000)});
 return page.evaluate(async()=>{const r=await fetch('/api/method/frappe.auth.get_logged_user',{cache:'no-store'});return r.ok?(await r.json()).message:null;});
}
async function actor(b,role,grant=null,state={}){
 const cold=await (grant?returningLogin(grant):login)(b,desk+'/login',role,false,state);
 assert.equal(await enter(cold,role),localUser(role));if(role!=='owner')return cold;
 await cold.context().close();const c=await b.newContext({serviceWorkers:'block',viewport:{width:1500,height:960}});
 await c.route('**/*',r=>[desk,issuer,gate].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
 const id=grant?grant[role]:credential(role,'issuer');if(separate)assert.equal(id.user,'deskwriter');
 const returning=grant?{password:state.password,secret:state.secret,lastCode:state.lastCode,singleLogin:true}:state;
 account=await accountPage(c,id,returning,false,separate?{role,email:ownerName}:undefined);
 if(grant)assert(returning.submitted&&returning.otpSubmitted&&account.subject===id.subject);assert(!(await c.cookies(desk)).some(v=>['sid','_p0v3_edge'].includes(v.name)));
 const p=await c.newPage();p.setDefaultTimeout(supervision.limit(25000));let passwords=0;const watch=r=>{if(new URL(r.url()).origin===issuer&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))passwords++;};p.on('request',watch);
 const [edge]=await Promise.all([p.waitForResponse(r=>{const u=new URL(r.url());return u.origin===gate&&u.pathname==='/oauth2/callback';}),p.goto(desk+'/login')]);assert([302,303].includes(edge.status()));assert.equal(await enter(p,role),localUser(role));p.off('request',watch);assert.equal(passwords,0);
 return p;
}
async function finish(p){
 // Use Desk's logout method and verify the consequence on the exact protected app, not just loss of a cookie.
 await p.evaluate(async()=>{await new Promise((resolve,reject)=>frappe.call({method:'logout',callback:resolve,error:()=>reject(new Error('Desk logout refused'))}));});
 const c=p.context();await p.goto(desk+'/login');await p.getByRole('link',{name:'Sign in with site account'}).waitFor();
 const state=await p.evaluate(async()=>{const r=await fetch('/api/method/frappe.auth.get_logged_user',{cache:'no-store'});return r.ok?(await r.json()).message:r.status;});assert(['Guest',403].includes(state));
 const refused=await p.evaluate(async user=>{const r=await fetch('/api/method/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({usr:user,pwd:'disabled-local-login'})});return {status:r.status,disabled:(await r.text()).includes('Login with username and password is not allowed')};},actors.writer);assert(refused.disabled&&[401,403].includes(refused.status));
 await logout(account.page);await p.goto(gate+'/oauth2/sign_out');assert(!(await c.cookies(desk)).some(v=>v.name==='_p0v3_edge'));
 await p.goto(desk+'/login');await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
 return {subject:account.subject,member:localUser('owner'),warmCallback:true,nativeLoginRefused:refused.status,reprompt:true};
}
module.exports={actor,finish,localUser};

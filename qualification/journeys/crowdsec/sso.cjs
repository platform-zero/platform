'use strict';
const assert = require('node:assert/strict');
const {launch,credential,origin,issuer:auth,gateway}=require('../../journey_core/browser.cjs');
const {login} = require('../../journey_core/gateway.cjs');
const {accountPage, logout, operatorProfile} = require('../keycloak/web.cjs');
const app=origin('decisions');
const ip1='192.0.2.81', ip2='198.51.100.82';
let stage='cold operator entry';
async function add(p, ip, duration) {
  await p.getByLabel('Ban IP').fill(ip); await p.getByLabel('Duration').selectOption(duration);
  const [reply]=await Promise.all([p.waitForResponse(r=>r.url()===app+'/ban' && r.request().method()==='POST'),p.getByRole('button',{name:'Add ban'}).click()]);
  assert.equal(reply.status(),303,'same-origin ban form response');
  const field=p.locator('form[action="/remove"] input[name=id]'); const id=await field.inputValue(); assert.match(id,/^[1-9]\d*$/); return id;
}
async function inspect(p,ip,id) {
  const r=await p.goto(app+'/?ip='+ip); assert.equal(r.status(),200);
  if(id)assert.equal(await p.locator('form[action="/remove"] input[name=id]').inputValue(),id);
  else await p.getByText('No active ban',{exact:true}).waitFor();
}
async function run(){const b=await launch(app);try{
  const state={}; const cold=await login(b,app+'/','owner',false,state); const subject=await cold.locator('#subject').innerText(); await cold.context().close();
  stage='fresh account-console login';const c=await b.newContext({serviceWorkers:'block'});
  await c.route('**/*',r=>[app,auth,gateway].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const id=credential('owner','issuer');const owner=await accountPage(c,id,state,false,operatorProfile('guard',id));assert.equal(owner.subject,subject); assert(!(await c.cookies(app)).some(x=>x.name==='_p0v3_edge'));
  stage='warm issuer to cold console';const p=await c.newPage();let code=false,callback=false;
  p.on('request',r=>{const u=new URL(r.url());if(u.origin===auth&&u.pathname.endsWith('/protocol/openid-connect/auth')&&u.searchParams.get('client_id')==='p0v3-edge')code=true;});
  p.on('response',r=>{const u=new URL(r.url());if(code&&u.origin===gateway&&u.pathname==='/oauth2/callback'&&[302,303].includes(r.status()))callback=true;});
  await p.goto(app+'/');assert.equal(await p.locator('#subject').innerText(),subject);assert(code&&callback);
  stage='check initial state';await inspect(p,ip1,null);await inspect(p,ip2,null);
  stage='create bans';const long=await add(p,ip2,'30m'),short=await add(p,ip1,'18s');assert.notEqual(short,long);await inspect(p,ip1,short);await inspect(p,ip2,long);
  await require('../../journey_core/review.cjs')(p,app);
  stage='nonoperator denied same decision';const denied=await login(b,app+'/?ip='+ip2,'outsider',true);
  await denied.getByText('CrowdSec operator membership required.',{exact:true}).waitFor();assert.equal(new URL(denied.url()).origin,app);
  const blocked=await denied.evaluate(async ([ip,id])=>{const r=await fetch('/remove',{method:'POST',body:new URLSearchParams({ip,id}),redirect:'error'});return [r.status,(await r.text()).trim()];},[ip2,long]);
  assert.deepEqual(blocked,[403,'CrowdSec operator membership required.']);await denied.context().close();
  stage='expiry and explicit removal';for(let i=0;i<35;i++){await p.goto(app+'/?ip='+ip1);if(await p.getByText('No active ban',{exact:true}).isVisible())break;await p.waitForTimeout(1000);}
  await inspect(p,ip1,null);await inspect(p,ip2,long);await Promise.all([p.waitForResponse(r=>r.url()===app+'/remove'&&r.status()===303),p.getByRole('button',{name:'Remove',exact:true}).click()]);await inspect(p,ip2,null);
  stage='separate issuer and gateway sign-out';await logout(owner.page);await p.goto(gateway+'/oauth2/sign_out');assert(!(await c.cookies(app)).some(x=>x.name==='_p0v3_edge'));await p.goto(app+'/?ip='+ip2);await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,auth);
  console.log(JSON.stringify({journey:'crowdsec-sso',subject,short,long,warmCallback:true,deniedRead:403,deniedRemove:403,expired:true,removed:true,reprompt:true}));
}finally{await b.close();}}
run().catch(e=>{console.error('CrowdSec SSO failed:',stage,e.name,String(e.stack).match(/(?:sso|gateway|browser|web)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

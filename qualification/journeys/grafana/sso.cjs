'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {credential,issuerStep,origin,issuer}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const app=origin('grafana');
const {api,begin,signIn,identity:verifyIdentity}=require('./access.cjs');
const states={owner:{},reader:{},outsider:{}}, ids={};
const subs=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'grafana-subs'),'utf8'));
const {fixture,accountEmail}=require('../../journey_core/fixtures.cjs');
const names=fixture('grafana');
for(const n of Object.values(names))assert.match(subs[n],/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
assert.equal(new Set(Object.values(subs)).size,3);
async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1440,height:960}});
  await c.route('**/*',r=>[app,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
async function identity(p,role){
  const id=await verifyIdentity(p,subs[names[role]],role==='owner'?'Editor':'Viewer');
  if(ids[role]!==undefined)assert.equal(id,ids[role]);ids[role]=id;
}
async function enter(c,role,warm=false){
  const id=credential(role,'issuer');assert.equal(id.user,names[role]);
  const p=await signIn(c,warm?null:page=>issuerStep(page,role,id,states[role],app));
  if(role==='outsider'){assert.equal((await api(p,'/api/user')).code,401);assert.equal((await c.cookies(app)).some(v=>v.name==='grafana_session'),false);}
  else await identity(p,role);return p;}
async function user(b,role){return enter(await context(b),role);}
async function finish(b,viewer,resource,title,uid){assert.notEqual(ids.owner,ids.reader);const url=viewer.url();assert(new URL(url).pathname.startsWith('/d/'+uid+'/'));await viewer.context().close();
  const c=await context(b),cred=credential('reader','issuer');const a=await accountPage(c,cred,states.reader,false,{role:'reader',email:accountEmail(names.reader)});assert.equal(a.subject,subs[names.reader]);
  const p=await enter(c,'reader',true);await p.goto(url);await p.getByText(title,{exact:true}).first().waitFor();
  const ex=await context(b),no=credential('outsider','issuer');const excluded=await accountPage(ex,no,states.outsider,true,{role:'outsider',email:accountEmail(names.outsider)});assert.equal(excluded.subject,subs[names.outsider]);
  const denied=await enter(ex,'outsider',true);const denial=await denied.evaluate(async path=>(await fetch(path,{cache:'no-store'})).status,resource);assert.equal(denial,401);
  const native=await denied.evaluate(async()=>(await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',redirect:'manual'})).status);assert.equal(native,403);await ex.close();
  await logout(a.page);await identity(p,'reader');await p.goto(app+'/logout');assert(!(await c.cookies(app)).some(v=>v.name==='grafana_session'));
  await p.goto(url);await p.waitForURL(u=>u.origin===app&&u.pathname==='/login');await begin(p);await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
  return {viewerSubject:a.subject,returningNativeId:ids.reader,excludedDashboard:denial,nativeLogin:native,separateSignouts:true,reprompt:true};}
function commissioned(){
  assert.equal(process.env.PW_CA_FRESH,'1');assert.equal(process.env.PW_CASE_ROSTER,'dash-excluded');
  return Object.fromEntries(Object.entries(states).map(([role,{password,secret}])=>{
    const user=names[role];assert(password&&secret);
    return [role,{user,password,secret:secret.replace(/\s/g,'').toUpperCase(),subject:subs[user]}];
  }));
}
module.exports={user,finish,commissioned};

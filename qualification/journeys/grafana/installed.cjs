'use strict';
// One optimistic update of the exact enrolled private dashboard, never an
// import or a wildcard overwrite on a returning site.
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {launch,issuer,returningStep}=require('../../journey_core/browser.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
const {accountPage,logout,clientLogout}=require('../keycloak/web.cjs');
const {api,identity,signIn,begin,denyOverwrite}=require('./access.cjs');
const {readDashboard,resourcePath,ds,expr}=require('./readback.cjs');
const origin=require('../../journey_core/browser.cjs').origin('grafana');
const home=process.env.PW_SITE;
const mark=require('../../full_stack/client-stage.cjs').clientMarker('grafana');
const store=(name,value)=>fs.writeFileSync(path.join(home,name),value,{flag:'wx',mode:0o600});
async function enter(browser,id,role,native){
 const c=await browser.newContext({serviceWorkers:'block',viewport:{width:1440,height:960}});
 await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
 const state={password:id.password,secret:id.secret,singleLogin:true};
 const editor=role==='Editor';
 const account=editor?null:await accountPage(c,id,state,false,{email:mailbox(id.user)});
 if(!editor)assert.equal(account.subject,id.subject);
 const page=await signIn(c,editor?p=>returningStep(p,id.user,state):null);
 assert(state.submitted&&state.otpSubmitted);
 if(role)assert.equal(await identity(page,id.subject,role),native);
 else {assert.equal((await api(page,'/api/user')).code,401);assert(!(await c.cookies(origin)).some(x=>x.name==='grafana_session'));}
 return {page,account,c};
}
async function current(page,url){
 return page.evaluate(async u=>{const r=await fetch(u,{cache:'no-store',redirect:'error'});if(r.status!==200)throw Error('dashboard unavailable');return r.json();},url);
}
async function finish({account,page,c},member){
 if(account)await logout(account.page);
 else await clientLogout(c,'grafana-web');
 if(member){
  assert.equal((await api(page,'/api/user')).code,200);
  await page.goto(origin+'/logout');assert(!(await c.cookies(origin)).some(k=>k.name==='grafana_session'));
  await begin(page);await page.locator('#username').waitFor();assert.equal(new URL(page.url()).origin,issuer);
 }
 await c.close();
}
async function returning(g){
 const {uid,resource,native}=g.binding,url=resourcePath(uid);
 mark('start');const browser=await launch(origin);
 try{
  mark('editor-signin');const editor=await enter(browser,g.owner,'Editor',native[0]);
  mark('viewer-signin');const viewer=await enter(browser,g.reader,'Viewer',native[1]);
  mark('excluded-signin');const excluded=await enter(browser,g.outsider);
  assert.equal((await api(excluded.page,url)).code,401);
  mark('original-dashboard');const previous=await current(editor.page,url);
  assert.equal(previous.metadata.uid,resource);assert.equal(previous.metadata.name,uid);
  assert(previous.metadata.resourceVersion);assert.equal(previous.spec.title,g.before);assert.notEqual(g.before,g.after);
  mark('title-update');const savedVersion=await editor.page.evaluate(async({url,previous,title})=>{
   previous.spec.title=title;
   const r=await fetch(url,{method:'PUT',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify(previous)});
   if(r.status!==200)throw Error('dashboard save refused');return (await r.json()).metadata.resourceVersion;
  },{url,previous,title:g.after});
  assert(savedVersion&&savedVersion!==previous.metadata.resourceVersion);
  mark('saved-dashboard');const {saved}=await readDashboard(viewer.page,{uid,title:g.after,ds,expr},()=>{});
  assert.equal(saved.metadata.uid,resource);assert.equal(saved.metadata.resourceVersion,savedVersion);
  mark('viewer-denial');assert.equal(await denyOverwrite(viewer.page,url,saved),403);
  mark('editor-readback');const unchanged=await current(editor.page,url);
  assert.equal(unchanged.spec.title,g.after);assert.equal(unchanged.metadata.resourceVersion,savedVersion);
  assert.equal(unchanged.metadata.uid,resource);
  mark('separate-signouts');await finish(excluded,false);await finish(viewer,true);await finish(editor,true);
 }finally{await browser.close();}
 store('observed','grafana.save-dashboard\n');
}
async function main(){
 const [mode]=process.argv.slice(2);
 if(mode==='commission'){
  assert.equal(process.env.PW_CA_FRESH,'1');assert.equal(process.env.PW_CASE_ROSTER,'dash-excluded');
  return require('./web.cjs').run((uid,actors)=>store('enrolled.json',JSON.stringify({uid,...actors})));
 }
 assert.equal(mode,'returning');assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
 await returning(JSON.parse(fs.readFileSync(path.join(home,'grant.json'),'utf8')));
}
if(require.main===module)main().catch(()=>{process.exitCode=1;});

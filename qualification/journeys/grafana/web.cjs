'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,credential,origin:route}=require('../../journey_core/browser.cjs');
const {login}=require('../../journey_core/gateway.cjs');
const origin=route('grafana');
const {ds,expr}=require('./readback.cjs');
let stage='start';
const mode=process.env.PW_GRAFANA_MODE || 'historical';
const oidc=mode==='sso'?require('./sso.cjs'):null;
async function user(b,role){if(oidc)return oidc.user(b,role);let p;
  if(mode==='direct'){const c=await b.newContext({serviceWorkers:'block'});await c.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());p=await c.newPage();await p.goto(origin+'/login');}
  else {assert.equal(mode,'historical');p=await login(b,origin+'/login',role);}const id=credential(role,'native');
  const form=p.locator('form').filter({has:p.locator('input[type=password]')});
  stage=`${role} Grafana login form`;
  await form.locator('input[name=user],input[name=username]').fill(id.user);await form.locator('input[type=password]').fill(id.password);
  stage=`${role} Grafana submit`;
  const [response]=await Promise.all([p.waitForResponse(r=>r.url()===origin+'/login'&&r.request().method()==='POST'),
    form.getByRole('button',{name:/^(Log in|Sign in)$/i}).click()]);
  assert.equal(response.status(),200);
  stage=`${role} Grafana signed-in navigation`;
  await p.waitForURL(u=>u.origin===origin&&u.pathname!=='/login');
  const me=await p.evaluate(async()=>{
    const response=await fetch('/api/user',{cache:'no-store',redirect:'error'});
    if(!response.ok)return {status:response.status};
    const u=await response.json();return {status:response.status,login:u.login,admin:u.isGrafanaAdmin};
  });
  assert.equal(me.status,200);
  assert.equal(me.login,id.user);
  assert.equal(me.admin,false);
  const orgs=await p.evaluate(async()=>{
    const response=await fetch('/api/user/orgs',{cache:'no-store',redirect:'error'});
    if(!response.ok)return {status:response.status};
    return {status:response.status,roles:(await response.json()).map(o=>o.role)};
  });
  assert.equal(orgs.status,200);
  assert.deepEqual(orgs.roles,[role==='owner'?'Editor':'Viewer']);
  return p;
}
function dashboard(uid,title){return {uid,title,schemaVersion:39,tags:['private-journey'],time:{from:'now-5m',to:'now'},timezone:'utc',panels:[{id:1,title:'Self-scrape CPU',type:'table',gridPos:{h:9,w:24,x:0,y:0},datasource:ds,targets:[{refId:'A',datasource:ds,expr,instant:true,range:false,format:'table'}]}]};}
async function create(b){
 const nonce=randomBytes(6).toString('hex'),uid='scrapes-'+nonce,title='Scrape readings '+nonce;
 stage='personal Editor';const editor=await user(b,'owner');stage='dashboard import';await editor.goto(origin+'/dashboard/import');
 await editor.locator('input[type=file]').setInputFiles({name:'scrapes.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(dashboard(uid,title)))});
 await editor.getByRole('button',{name:'Import',exact:true}).click();await editor.waitForURL(u=>u.pathname.startsWith('/d/'+uid+'/'));
 await editor.getByText('Self-scrape CPU',{exact:true}).first().waitFor();
 return {editor,uid,title};
}
async function run(){const b=await launch(origin);
try{
 const {editor,uid,title}=await create(b);
 stage='personal Viewer';const viewer=await user(b,'reader');stage='find saved dashboard';
 const {saved,resource}=await require('./readback.cjs').readDashboard(viewer,{uid,title,ds,expr},label=>{stage=label;});
 await require('../../journey_core/review.cjs')(viewer,origin);
 stage='viewer overwrite';const denial=await denyOverwrite(viewer,resource,saved);stage+=' ('+denial+')';assert.equal(denial,403);
 stage='editor confirms original';await editor.reload();await editor.getByText(title,{exact:true}).first().waitFor();
 const check=await editor.evaluate(async path=>(await(await fetch(path,{cache:'no-store'})).json()),resource);assert.equal(check.spec.title,title);assert.equal(check.metadata.resourceVersion,saved.metadata.resourceVersion);
 stage='warm return, admission and sign-outs';const controls=oidc?await oidc.finish(b,viewer,resource,title,uid):{};
 console.log(JSON.stringify({journey:'grafana-dashboard',mode,...controls,uid,editor:'Editor',viewer:'Viewer',datasource:ds.uid,target:'prometheus:9090',overwrite:denial}));
}finally{await b.close();}}
async function denyOverwrite(viewer,resource,saved){
  return viewer.evaluate(async({resource,saved})=>{
    saved.spec.title+=' modified';
    const r=await fetch(resource,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(saved)});
    return r.status;
  },{resource,saved});
}
module.exports={user,dashboard,origin,ds,expr,denyOverwrite};
if(require.main===module)run().catch(e=>{
  const phases=['start','personal Editor','dashboard import','personal Viewer','find saved dashboard',
    'read visible series','viewer opens saved resource','viewer overwrite','editor confirms original','warm return, admission and sign-outs'];
  const at=phases.indexOf(stage.replace(/ \([0-9]{3}\)$/,''));
  console.error('Grafana failed:',stage,e.name,String(e.stack).match(/(?:web|sso|gateway|browser)\.cjs:\d+/)?.[0]||'');
  process.exitCode=process.env.PW_FULL_FAILURE_STEP==='grafana'&&at>=0?40+at:1;
});

'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,credential}=require('../seafile/browser.cjs');
const {login}=require('../prometheus/gateway.cjs');
const origin='https://grafana.p0.home.arpa',ds={uid:'p0-prometheus',type:'prometheus'},expr='process_cpu_seconds_total{instance="prometheus:9090",job="prometheus"}';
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
  const me=await p.evaluate(async()=>{const u=await(await fetch('/api/user')).json();return [u.login,u.isGrafanaAdmin];});assert.deepEqual(me,[id.user,false]);const orgs=await p.evaluate(async()=>(await(await fetch('/api/user/orgs')).json()).map(o=>o.role));assert.deepEqual(orgs,[role==='owner'?'Editor':'Viewer']);return p;}
function dashboard(uid,title){return {uid,title,schemaVersion:39,tags:['private-journey'],time:{from:'now-5m',to:'now'},timezone:'utc',panels:[{id:1,title:'Self-scrape CPU',type:'table',gridPos:{h:9,w:24,x:0,y:0},datasource:ds,targets:[{refId:'A',datasource:ds,expr,instant:true,range:false,format:'table'}]}]};}
async function run(){const b=await launch(origin),nonce=randomBytes(6).toString('hex'),uid='scrapes-'+nonce,title='Scrape readings '+nonce;
try{
 stage='personal Editor';const editor=await user(b,'owner');stage='dashboard import';await editor.goto(origin+'/dashboard/import');
 await editor.locator('input[type=file]').setInputFiles({name:'scrapes.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(dashboard(uid,title)))});
 await editor.getByRole('button',{name:'Import',exact:true}).click();await editor.waitForURL(u=>u.pathname.startsWith('/d/'+uid+'/'));
 await editor.getByText('Self-scrape CPU',{exact:true}).first().waitFor();
 stage='personal Viewer';const viewer=await user(b,'reader');stage='find saved dashboard';await viewer.goto(origin+'/dashboards');
 const entry=viewer.getByRole('link',{name:title,exact:true});await entry.waitFor();
 const q=viewer.waitForResponse(r=>new URL(r.url()).origin===origin&&new URL(r.url()).pathname==='/api/ds/query'&&r.request().method()==='POST'&&r.request().postData()?.includes(expr.split('{')[0]));await entry.click();
 const result=await q;assert.equal(result.status(),200);const frames=(await result.json()).results.A.frames;
 stage='read visible series';await viewer.getByText('Self-scrape CPU',{exact:true}).first().waitFor();await viewer.getByText('prometheus:9090',{exact:true}).first().waitFor();
 const queries=result.request().postDataJSON().queries;assert(queries.some(q=>q.datasource.uid===ds.uid&&q.expr===expr));
 assert(frames.some(f=>{const {fields}=f.schema,{values}=f.data;
   return fields.some((field,i)=>field.type==='number'&&field.labels?.instance==='prometheus:9090'&&field.labels?.job==='prometheus'&&values[i].some(Number.isFinite)) ||
     fields.some((field,i)=>field.name==='instance'&&values[i].some((v,j)=>v==='prometheus:9090'&&fields.some((s,k)=>s.name==='job'&&values[k][j]==='prometheus')&&fields.some((s,k)=>s.type==='number'&&Number.isFinite(values[k][j]))));}));
 stage='viewer opens saved resource';const resource='/apis/dashboard.grafana.app/v1beta1/namespaces/default/dashboards/'+uid;
 const original=await viewer.evaluate(async path=>{const r=await fetch(path);return {code:r.status,saved:r.ok?await r.json():null};},resource);stage+=' ('+original.code+')';assert.equal(original.code,200);
 const saved=original.saved;assert.equal(saved.metadata.name,uid);assert.equal(saved.spec.title,title);assert(saved.metadata.resourceVersion);
 stage='viewer overwrite';const denial=await viewer.evaluate(async({resource,saved})=>{saved.spec.title+=' modified';const r=await fetch(resource,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(saved)});return r.status;},{resource,saved});stage+=' ('+denial+')';assert.equal(denial,403);
 stage='editor confirms original';await editor.reload();await editor.getByText(title,{exact:true}).first().waitFor();
 const check=await editor.evaluate(async path=>(await(await fetch(path,{cache:'no-store'})).json()),resource);assert.equal(check.spec.title,title);assert.equal(check.metadata.resourceVersion,saved.metadata.resourceVersion);
 stage='warm return, admission and sign-outs';const controls=oidc?await oidc.finish(b,viewer,resource,title,uid):{};
 console.log(JSON.stringify({journey:'grafana-dashboard',mode,...controls,uid,editor:'Editor',viewer:'Viewer',datasource:ds.uid,target:'prometheus:9090',overwrite:denial}));
}finally{await b.close();}}
run().catch(e=>{console.error('Grafana failed:',stage,e.name,String(e.stack).match(/(?:web|sso|gateway|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

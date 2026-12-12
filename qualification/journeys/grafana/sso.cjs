'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {credential,issuerStep}=require('../seafile/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const app='https://grafana.p0.home.arpa',issuer='https://auth.p0.home.arpa',callback='/login/generic_oauth';
const states={owner:{},reader:{},outsider:{}}, ids={};
const subs=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'grafana-subs'),'utf8'));
const profile=process.env.PW_CASE_ROSTER??'original';assert(['original','dash-excluded'].includes(profile));
const names={owner:'dashmaint',reader:'dashviewer',outsider:profile==='dash-excluded'?'dashdenied':'labowner'};
for(const n of Object.values(names))assert.match(subs[n],/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
assert.equal(new Set(Object.values(subs)).size,3);
async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1440,height:960}});
  await c.route('**/*',r=>[app,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
async function api(p,endpoint){return p.evaluate(async path=>{const r=await fetch(path,{cache:'no-store'});if(!r.ok)return {code:r.status};
  const o=await r.json();return {code:r.status,value:Array.isArray(o)?o.map(v=>v.role):{id:o.id,login:o.login,admin:o.isGrafanaAdmin}};},endpoint);}
async function identity(p,role){const u=await api(p,'/api/user');assert.equal(u.code,200);assert.equal(u.value.login,subs[names[role]]);assert.equal(u.value.admin,false);
  assert(Number.isSafeInteger(u.value.id)&&u.value.id>0);if(ids[role]!==undefined)assert.equal(u.value.id,ids[role]);ids[role]=u.value.id;
  assert.deepEqual((await api(p,'/api/user/orgs')).value,[role==='owner'?'Editor':'Viewer']);}
async function begin(p){await p.goto(app+'/login');assert.equal(new URL(p.url()).origin,app);
  assert.equal(await p.locator('input[type=password]:visible').count(),0);
  const sign=p.getByText(/sign in with site account/i).first();await sign.click();}
async function enter(c,role,warm=false){const p=await c.newPage(),id=credential(role,'issuer');assert.equal(id.user,names[role]);
  assert.equal((await c.cookies(app)).filter(x=>x.name==='grafana_session').length,0);let auth=false,status=0,password=0;
  p.setDefaultTimeout(16000);p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;
    if(u.origin===issuer&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))password++;
    if(r.isNavigationRequest()&&u.origin===issuer&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth')auth||=
      q.get('client_id')==='grafana-web'&&q.get('redirect_uri')===app+callback&&q.get('response_type')==='code'&&q.get('code_challenge_method')==='S256'&&/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')||'')&&!!q.get('state');});
  p.on('response',r=>{const u=new URL(r.url());if(r.request().isNavigationRequest()&&u.origin===app&&u.pathname===callback&&u.searchParams.has('code')&&u.searchParams.has('state'))status=r.status();});
  await begin(p);
  for(let i=0;i<160;i++){const u=new URL(p.url());if(u.origin===issuer&&!warm)await issuerStep(p,role,id,states[role],app);
    if(status&&u.origin===app&&u.pathname!==callback)break;await p.waitForTimeout(200);}
  console.log('Grafana OIDC',role,JSON.stringify({s256:auth,callbackStatus:status,warm,passwordPosts:password}));assert(auth&&[302,303,307].includes(status));assert(warm?password===0:password>0);
  assert.equal(new URL(p.url()).origin,app);
  if(role==='outsider'){assert.equal((await api(p,'/api/user')).code,401);assert.equal((await c.cookies(app)).some(v=>v.name==='grafana_session'),false);}
  else await identity(p,role);return p;}
async function user(b,role){return enter(await context(b),role);}
async function finish(b,viewer,resource,title,uid){assert.notEqual(ids.owner,ids.reader);const url=viewer.url();assert(new URL(url).pathname.startsWith('/d/'+uid+'/'));await viewer.context().close();
  const c=await context(b),cred=credential('reader','issuer');const a=await accountPage(c,cred,states.reader,false,{role:'reader',email:'dashviewer@p0.home.arpa'});assert.equal(a.subject,subs.dashviewer);
  const p=await enter(c,'reader',true);await p.goto(url);await p.getByText(title,{exact:true}).first().waitFor();
  const ex=await context(b),no=credential('outsider','issuer');const excluded=await accountPage(ex,no,states.outsider,true,{role:'outsider',email:profile==='dash-excluded'?'dashdenied@p0.home.arpa':'labowner@p0.invalid'});assert.equal(excluded.subject,subs[names.outsider]);
  const denied=await enter(ex,'outsider',true);const denial=await denied.evaluate(async path=>(await fetch(path,{cache:'no-store'})).status,resource);assert.equal(denial,401);
  const native=await denied.evaluate(async()=>(await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',redirect:'manual'})).status);assert.equal(native,403);await ex.close();
  await logout(a.page);await identity(p,'reader');await p.goto(app+'/logout');assert(!(await c.cookies(app)).some(v=>v.name==='grafana_session'));
  await p.goto(url);await p.waitForURL(u=>u.origin===app&&u.pathname==='/login');await begin(p);await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
  return {viewerSubject:a.subject,returningNativeId:ids.reader,excludedDashboard:denial,nativeLogin:native,separateSignouts:true,reprompt:true};}
module.exports={user,finish};

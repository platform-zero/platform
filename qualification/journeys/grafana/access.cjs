'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {origin,issuer}=require('../../journey_core/browser.cjs');
const app=origin('grafana'),callback='/login/generic_oauth';

async function api(p,endpoint){
  return p.evaluate(async path=>{
    const r=await fetch(path,{cache:'no-store',redirect:'error'});
    if(!r.ok)return {code:r.status};
    const o=await r.json();
    return {code:r.status,value:Array.isArray(o)?o.map(v=>v.role):{id:o.id,login:o.login,admin:o.isGrafanaAdmin}};
  },endpoint);
}
async function identity(p,subject,role){
  assert.equal(new URL(p.url()).origin,app);
  assert(['Editor','Viewer'].includes(role));
  const u=await api(p,'/api/user');
  assert.equal(u.code,200);assert.equal(u.value.login,subject);assert.equal(u.value.admin,false);
  assert(Number.isSafeInteger(u.value.id)&&u.value.id>0);
  assert.deepEqual(await api(p,'/api/user/orgs'),{code:200,value:[role]});
  return u.value.id;
}
async function begin(p,options={}){
  await p.goto(app+'/login');assert.equal(new URL(p.url()).origin,app);
  assert.equal(await p.locator('input[type=password]:visible').count(),0);
  await p.getByText(/sign in with site account/i).first().click(options);
}
function authorization(request){
  const u=new URL(request.url()),q=u.searchParams;
  return request.isNavigationRequest()&&u.origin===issuer&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth'&&
    q.get('client_id')==='grafana-web'&&q.get('redirect_uri')===app+callback&&q.get('response_type')==='code'&&
    q.get('code_challenge_method')==='S256'&&/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')||'')&&!!q.get('state');
}
async function signIn(c,advance){
  assert.equal((await c.cookies(app)).filter(x=>x.name==='grafana_session').length,0);
  const p=await c.newPage(),states=[],callbacks=[];
  let passwords=0;
  p.setDefaultTimeout(supervision.limit(16000));
  p.on('request',r=>{
    if(new URL(r.url()).origin===issuer&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))passwords++;
    if(authorization(r))states.push(new URL(r.url()).searchParams.get('state'));
  });
  p.on('response',r=>{
    const u=new URL(r.url());
    if(r.request().isNavigationRequest()&&u.origin===app&&u.pathname===callback&&u.searchParams.get('code'))
      callbacks.push({state:u.searchParams.get('state'),status:r.status()});
  });
  await begin(p);
  for(let i=0;i<supervision.polls(160);i++){
    const u=new URL(p.url());
    if(u.origin===issuer&&advance)await advance(p);
    if(callbacks.length&&u.origin===app&&u.pathname!==callback)break;
    await p.waitForTimeout(200);
  }
  assert.equal(states.length,1);assert.equal(callbacks.length,1);
  assert(callbacks[0].state===states[0]&&[302,303,307].includes(callbacks[0].status));
  assert(advance?passwords>0:passwords===0);assert.equal(new URL(p.url()).origin,app);
  return p;
}
async function denyOverwrite(viewer,resource,saved){
  return viewer.evaluate(async({resource,saved})=>{
    saved.spec.title+=' modified';
    const r=await fetch(resource,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(saved)});
    return r.status;
  },{resource,saved});
}
module.exports={api,identity,begin,authorization,signIn,denyOverwrite};

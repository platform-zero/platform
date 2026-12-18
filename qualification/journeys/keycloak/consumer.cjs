'use strict';
// Verify the issuer-to-consumer return in the existing browser session.
const assert=require('node:assert/strict');
const {origin,issuer,gateway}=require('../../journey_core/routes.cjs');
const app=origin('prometheus');
const entry=app+'/query';
const name='_p0v3_edge';

function checkCookie(headers,cookies,status,completed){
  const selected=headers.filter(h=>h.startsWith(name+'='));
  assert(selected.length===1&&selected[0].length<=8192,'ambiguous edge response');
  const [pair,...rest]=selected[0].split(';');
  const jar=cookies.filter(c=>c.name===name);
  assert(jar.length===1&&jar[0].value&&pair===name+'='+jar[0].value,'missing or replaced edge cookie');
  const [issued]=jar;
  const attrs=new Map();
  for(const part of rest){
    const [key,...value]=part.trim().split('=');
    const lower=key.toLowerCase();
    assert(!attrs.has(lower)&&value.length<=1,'ambiguous cookie attribute');
    attrs.set(lower,value.length?value[0]:true);
  }
  assert(attrs.size===6&&attrs.get('path')==='/'&&attrs.get('secure')===true&&attrs.get('httponly')===true&&
    attrs.get('samesite')==='Lax'&&attrs.get('max-age')==='900','unexpected edge cookie scope');
  const domain=new URL(gateway).hostname.slice('keycloak-auth'.length);
  assert([domain,domain.slice(1)].includes(attrs.get('domain'))&&issued.domain===domain);
  assert(issued.path==='/'&&issued.secure===true&&issued.httpOnly===true&&issued.sameSite==='Lax');
  assert(Number.isSafeInteger(completed)&&Math.abs(issued.expires-completed-900)<3,'edge lifetime differs');
  assert([302,303].includes(status));
}

async function returnToConsumer(context){
  assert(!(await context.cookies(app)).some(c=>c.name===name),'pre-existing gateway state');
  const page=await context.newPage();
  const authorizations=[],callbacks=[];
  let prompts=0;
  function request(r){
    const u=new URL(r.url());
    if(u.origin!==issuer)return;
    if(r.method()==='POST'&&u.pathname.includes('/login-actions/'))prompts++;
    if(r.isNavigationRequest()&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth')authorizations.push(u);
  }
  function response(r){
    const u=new URL(r.url());
    if(u.origin===gateway&&u.pathname==='/oauth2/callback')callbacks.push({r,u,completed:Math.floor(Date.now()/1000)});
  }
  page.on('request',request);page.on('response',response);
  try{
    const result=await page.goto(entry);
    assert(result?.status()===200&&new URL(page.url()).origin===app);
    await page.getByRole('button',{name:'Execute',exact:true}).waitFor();
    assert(prompts===0&&authorizations.length===1&&callbacks.length===1,'unexpected issuer handoff');
    const params=authorizations[0].searchParams;
    const {r,u,completed}=callbacks[0];
    const one=(p,k)=>p.getAll(k).length===1&&p.get(k);
    assert(one(params,'client_id')==='p0v3-edge'&&one(params,'redirect_uri')===gateway+'/oauth2/callback');
    assert(one(params,'code_challenge_method')==='S256'&&/^[\w-]{43}$/.test(one(params,'code_challenge')));
    assert(r.request().isNavigationRequest()&&r.request().method()==='GET'&&one(u.searchParams,'code')&&
      !u.searchParams.has('error')&&one(params,'state')&&one(u.searchParams,'state')===params.get('state'));
    checkCookie(await r.headerValues('set-cookie'),await context.cookies(app),r.status(),completed);
    return {page,gatewayCallback:r.status(),issuerPasswordPosts:prompts};
  }finally{page.off('request',request);page.off('response',response);}
}
module.exports={returnToConsumer,checkCookie};

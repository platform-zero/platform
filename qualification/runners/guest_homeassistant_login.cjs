'use strict';
const {need} = require('./guest_multi_origin.cjs');
const {HOME,SESSION,edge,identity} = require('./guest_homeassistant_contract.cjs');
const {socketGate} = require('./guest_homeassistant_socket.cjs');
const base=HOME+'/';
const localReturn=s=>[base,base+'?auth_callback=1',base+'lovelace/0?auth_callback=1'].includes(s);
const authorize=u=>u.origin===HOME && u.pathname==='/auth/authorize' &&
  u.searchParams.getAll('client_id').length===1 && u.searchParams.get('client_id')===base &&
  u.searchParams.getAll('redirect_uri').length===1 && localReturn(u.searchParams.get('redirect_uri'));
// HA portion of the trusted v2 per-hop policy. All other hosts/issuer hops
// remain subject to the separate existing S256 + bound callback/session policy.
function appGate(phase,role,a) {
  const ws=socketGate(phase,role); let state='edge',flow,nativeState,callbackBase,code,bad=false;
  const policy=(u,method,type,main,body)=>{
    if (!main || u.origin!==HOME || u.username || u.password || u.hash) return false;
    if (state==='edge') return u.href===base && method==='GET' && type==='Document';
    const p=u.pathname;
    if (method==='GET') {
      if (type==='Document') {
        if(authorize(u) && state==='ready') {nativeState=u.searchParams.get('state');callbackBase=u.searchParams.get('redirect_uri');return true;}
        if(state==='exchange' && u.searchParams.has('code')){
          const q=new URL(u);code=q.searchParams.get('code');if(q.searchParams.getAll('code').length!==1 || !/^[a-zA-Z0-9._~-]{1,1024}$/.test(code) || q.searchParams.get('state')!==nativeState || q.searchParams.getAll('state').length>1)return false;
          q.searchParams.delete('code');q.searchParams.delete('state');return q.href===callbackBase;
        }
        return localReturn(u.href) || (!u.search && ['/lovelace','/lovelace/0','/config/users'].includes(p));
      }
      return /^\/(?:frontend_latest|frontend_es5|static|locales|auth\/translations|translations)\//.test(p) ||
        ['/manifest.json','/auth/providers','/service_worker.js','/auth/authorize','/favicon.ico'].includes(p);
    }
    if (!['Fetch','XHR'].includes(type) || method!=='POST' || u.search || typeof body!=='string' || body.length>4096) return false;
    if (p==='/auth/login_flow' && state==='ready') {
      const d=JSON.parse(body);
      if(d.client_id!==base || !localReturn(d.redirect_uri) || JSON.stringify(d.handler)!=='["homeassistant",null]') return false;
      state='start';return true;
    }
    if (p==='/auth/login_flow/'+flow && state==='submit') {
      const d=JSON.parse(body);
      if(d.client_id!==base || d.username!==a.haLogin || typeof d.password!=='string' || !d.password.length ||
        Object.keys(d).some(k=>!['client_id','username','password'].includes(k))) return false;
      state='exchange';return true;
    }
    if(p==='/auth/token' && state==='exchange') {
      const q=new URLSearchParams(body);
      if(q.getAll('client_id').length!==1 || q.get('client_id')!==base || q.getAll('grant_type').length!==1 ||
        q.get('grant_type')!=='authorization_code' || q.getAll('code').length!==1 || !code || q.get('code')!==code ||
        [...q.keys()].some(k=>!['client_id','grant_type','code'].includes(k))) return false;
      state='app';return true;
    }
    return false;
  };
  return {policy(...args){let allowed=false;try{allowed=policy(...args);return allowed;}finally{if(!allowed && !['GET','HEAD'].includes(args[1]))bad=true;}},
    connect:ws.connect,historyRead:ws.historyRead,arm:ws.arm,confirm:ws.confirm, done(){need(!bad && state==='app');ws.done();},
    verified(){need(state==='edge');state='ready';ws.afterGateway();},
    form(data){need(state==='start' && data?.type==='form' && /^[0-9a-f]{32}$/.test(data.flow_id));flow=data.flow_id;state='form';},
    submit(){need(state==='form');state='submit';}};
}
async function login(page,role,a,gate,password) {
  // Verify the gate in this very context before ever releasing the local password.
  const r=await page.goto(SESSION,{waitUntil:'commit'});
  need(r && r.url()===SESSION && r.request().frame()===page.mainFrame() && r.request().method()==='GET' &&
    !r.request().redirectedFrom() && !r.fromServiceWorker() && !await r.headerValue('location'));
  const h={}; for(const k of ['user','preferred-username','email','groups']) h[k]=await r.headerValues('x-auth-request-'+k);
  edge(role,a,r.status(),h); gate.verified();
  const [flow]=await Promise.all([page.waitForResponse(x=>x.url()===base+'auth/login_flow' && x.request().method()==='POST' &&
    x.request().frame()===page.mainFrame() && !x.request().redirectedFrom()),page.goto(base,{waitUntil:'domcontentloaded'})]);
  need(flow.status()===200);gate.form(await flow.json());
  const form=page.locator('ha-authorize');await form.locator('input[name=username]').waitFor();
  need(authorize(new URL(page.url())));const secret=await password(role);
  need(typeof secret==='string' && secret.length>=8 && secret.length<=512 && authorize(new URL(page.url())));
  await form.locator('input[name=username]').fill(a.haLogin);await form.locator('input[name=password]').fill(secret);
  gate.submit();await form.getByRole('button',{name:/^(Log in|Sign in|Next)$/i}).click();
  await actor(page,role,a.haId);
}
async function actor(page,role,id) {
  need(new URL(page.url()).origin===HOME);
  await page.waitForFunction(()=>!!document.querySelector('home-assistant')?.hass?.user,null,{timeout:15000});
  const u=await page.evaluate(()=>{const {id,is_owner,is_admin}=document.querySelector('home-assistant').hass.user;return {id,is_owner,is_admin};});
  identity(role,id,u);
}
module.exports={appGate,login,actor};

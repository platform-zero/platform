'use strict';
const {launch,parsed,one,need}=require('./guest_multi_origin.cjs');
const {authorization,validCallback}=require('./guest_searxng.cjs');
const {entry}=require('./guest_jupyterhub_login.cjs');
const {hubPhase}=require('./guest_jupyterhub_phase.cjs');
const rec=require('./guest_jupyterhub_record.cjs');
const issuer='https://auth.p0.home.arpa',edge='https://keycloak-auth.p0.home.arpa',cb=edge+'/oauth2/callback';
const origins=[issuer,edge,rec.origin],realm='/realms/p0v3';
function actorPolicy(role){
  let state=null,returned=false;const worker='/user/'+role+'/';
  return (u,m,type,main)=>{
    const p=u.pathname,doc=type==='Document',get=m==='GET';if(!main || /%2f|%5c|%2e|\\/i.test(p))return false;
    if(u.origin===edge){
      if(!doc || !get)return false;
      if(!state && p==='/oauth2/start')return one(u.searchParams,'rd',entry) && [...u.searchParams.keys()].length===1;
      if(!returned && state && validCallback(u,state)){returned=true;return true;}
      return returned && u.href===edge+'/oauth2/auth';
    }
    if(u.origin===issuer){
      if(!doc && get)return p.startsWith('/resources/') || p==='/favicon.ico';
      if(!doc || returned)return false;
      if(get && !state && authorization(u,'p0v3-edge',cb,entry)){state=u.searchParams.get('state');return true;}
      return !!state && ['GET','POST'].includes(m) && [realm+'/login-actions/authenticate',realm+'/login-actions/required-action',realm+'/login-actions/action-token'].includes(p) && one(u.searchParams,'client_id','p0v3-edge');
    }
    if(u.origin!==rec.origin)return false;
    if(!returned)return get && doc && u.href===entry;
    if(p==='/hub/login')return doc && (get?u.href===entry:m==='POST' && (u.href===entry || !u.search));
    if(p==='/hub/api/user' || p==='/hub/home')return get && doc && !u.search;
    if(p.startsWith('/hub/static/'))return get && !doc;
    if(p==='/hub/api/users/'+role+'/server')return m==='DELETE' && !doc;
    if(p==='/hub/api/users/'+role+'/server/progress')return get && !doc;
    if(p==='/hub/spawn' || p==='/hub/spawn/'+role || p==='/hub/spawn-pending/'+role)return doc && (get || m==='POST');
    if(p==='/hub/api/oauth2/authorize')return doc && get && one(u.searchParams,'client_id','jupyterhub-user-'+role) && one(u.searchParams,'redirect_uri',rec.origin+worker+'oauth_callback');
    if(!p.startsWith(worker))return get && doc && (p==='/user/bob/lab' || /^\/user\/alice\/lab\/tree\/p0v3-[0-9a-f]{24}\.ipynb$/.test(p));
    if(!['alice','bob'].includes(role))return false;
    const suffix=p.slice(worker.length);
    if(doc)return get && (suffix==='oauth_callback' || suffix==='' || suffix==='lab' || /^lab\/tree\/(?:Untitled\d*|p0v3-[a-f0-9]{24})\.ipynb$/.test(suffix));
    if(!get)return /^(?:api\/contents(?:\/[^/]+)?|api\/sessions(?:\/[a-f0-9-]+)?)$/.test(suffix);
    return /^(?:static\/|lab\/static\/|lab\/api\/(?:themes|settings|translations|workspaces)\/)/.test(suffix) ||
      /^(?:api\/(?:me|status|kernelspecs|kernels|sessions|contents(?:\/(?:Untitled\d*|p0v3-[a-f0-9]{24})\.ipynb)?))$/.test(suffix);
  };
}
async function main(){
  const [pw,elf,mode]=process.argv.slice(2),lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const recv=async()=>{const line=(await lines.next()).value;need(line && line.length<32768);return JSON.parse(line);};
  const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
  const browser=await launch(pw,elf,origins);
  try{
    if(mode==='untrusted'){for(const o of origins){const p=await browser.newPage();try{await p.goto(o);throw Error('trusted');}catch(e){need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));}finally{await p.close();}}send({untrusted:true});return;}
    need(mode==='run');const packet=await recv(),gates=new Map();
    const grant=async(role,op,extra)=>{send({role,op,...extra});const {value}=await recv();need(typeof value==='string');return value;};
    const ui=await hubPhase(packet,{browser,intentDirectory:packet.root,grant,nativePassword:r=>grant(r,'native'),policy:(r,...args)=>{
      if(!gates.has(r))gates.set(r,actorPolicy(r));return gates.get(r)(...args);}});send({ui});
  }finally{await browser.close();}
}
if(require.main===module)main().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
module.exports={actorPolicy};

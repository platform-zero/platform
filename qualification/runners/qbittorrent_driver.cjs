'use strict';
const {launch,fresh,nativeSubmit,need}=require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback}=require('./guest_searxng.cjs');
const app=require('./guest_qbittorrent.cjs');
const issuer='https://auth.p0.home.arpa', edge='https://keycloak-auth.p0.home.arpa', origin='https://qbittorrent.p0.home.arpa', root=origin+'/', cb=edge+'/oauth2/callback',session=edge+'/oauth2/auth';
const origins=[issuer,edge,origin];
function guard(o,owner) {
  let state,armed,posts=0,returned=false;
  const gate=app.appBoundary(o,(u,m,t,main)=>{
    if(u.origin===issuer && m==='GET' && t!=='Document') return u.pathname.startsWith('/resources/') || u.pathname==='/favicon.ico';
    if(!main || t!=='Document') return false;
    if(m==='GET' && u.href===session) return owner?returned:!state;
    if(!state && m==='GET' && authorization(u,'p0v3-edge',cb,root)){ state=u.searchParams.get('state'); return true; }
    if(owner && state && !returned){
      if(m==='POST' && posts<2 && armed===u.href && authn(u.href)){armed=null;posts++;return true;}
      if(m==='GET' && posts===1 && u.origin===issuer && u.pathname==='/realms/p0v3/login-actions/authenticate' && u.searchParams.get('client_id')==='p0v3-edge') return true;
      if(m==='GET' && posts===2 && validCallback(u,state)){returned=true;return true;}
    }
    return false;
  });
  return {gate,arm(u){need(!armed && !returned && state && authn(u));armed=u;},callback(u){return returned && validCallback(new URL(u),state);}};
}
async function run(browser,receive,emit) {
  const {original,owner,password}=await receive(); need(owner.login==='labowner' && /^[a-f0-9]{64}$/.test(password));
  const anon=guard(original,false);
  const anonymous=await fresh(browser,origins,issuer,anon.gate.policy,p=>app.anonymous(p,original));
  const g=guard(original,true);
  const result=await fresh(browser,origins,issuer,g.gate.policy,async page=>{
    const first=await page.goto(root,{waitUntil:'domcontentloaded'});
    need(first?.status()===200 && first.request().redirectedFrom()?.url()===root && authorization(new URL(first.url()),'p0v3-edge',cb,root));
    await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:owner.login,password},u=>g.arm(u));
    await page.locator('#kc-otp-login-form [name=otp]').waitFor({state:'visible'});
    emit({need:'otp'}); const {otp}=await receive(); need(/^\d{6}$/.test(otp));
    const [entry]=await Promise.all([page.waitForResponse(r=>r.url()===root && r.frame()===page.mainFrame() && r.request().redirectedFrom() && g.callback(r.request().redirectedFrom().url())),
      nativeSubmit(page,'#kc-otp-login-form',page.url(),authn,{otp},u=>g.arm(u))]);
    need(entry.status()===200); await page.waitForURL(root);
    return app.ownerHistory(page,original,owner,g.gate,async()=>{emit({need:'local'});return (await receive()).local;},async()=>{emit({need:'intent'});need((await receive()).armed===true);});
  });
  return {...result,anonymous};
}
async function main(){
  const [modulePath,binary,mode]=process.argv.slice(2);need(mode==='journey');
  const input=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const emit=p=>process.stdout.write(JSON.stringify(p)+'\n');const receive=async()=>JSON.parse((await input.next()).value);
  const browser=await launch(modulePath,binary,origins); try {emit(await run(browser,receive,emit));} finally {await browser.close();}
}
if(require.main===module)main().then(()=>process.exit(0),()=>process.exit(1));
module.exports={run,guard};

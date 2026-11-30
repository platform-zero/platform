'use strict';
// Selected GROUP route -> Keycloak -> oauth2-proxy -> separate native login.
// Inputs and the one-use verification link stay on the private worker pipe.
const {need,nativeSubmit,one,parsed}=require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback}=require('./guest_searxng.cjs');
const AUTH='https://auth.p0.home.arpa', EDGE='https://keycloak-auth.p0.home.arpa', APP='https://donetick.p0.home.arpa';
const HOME=APP+'/', SESSION=EDGE+'/oauth2/auth', CALLBACK=EDGE+'/oauth2/callback', REALM='/realms/p0v3';
const IDP=REALM+'/login-actions/', client='p0v3-edge';
const groups={owner:['operators','users'],assignee:['dt-web'],nonmember:['dt-web'],visitor:[]};
const hex=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
function sameSubject(role,a,status,h){
  need(status===202 && Object.hasOwn(groups,role));
  for(const [k,v] of [['user',a.subject],['email',a.email],['preferred-username',a.login]])
    need(h[k]?.length===1 && h[k][0]===v);
  need(Array.isArray(h.groups) && h.groups.length<=1);
  const claims=(h.groups[0]||'').split(',').map(x=>x.trim()).filter(Boolean).sort();
  need(JSON.stringify(claims)===JSON.stringify(groups[role]));
}
function loginGate(role,firstUse){
  need(Object.hasOwn(groups,role) && typeof firstUse==='boolean');
  let state,tab,armed,redeem,native=false,session=false,taskPolicy;
  const spent=new Set(); let badWrite=false;
  function scoped(u,exec){return u.origin===AUTH && u.pathname===IDP+'required-action' && one(u.searchParams,'client_id',client) &&
    one(u.searchParams,'tab_id',tab) && one(u.searchParams,'execution',exec) &&
    [...u.searchParams.keys()].every(k=>['client_id','tab_id','execution','session_code','client_data','mode'].includes(k) && u.searchParams.getAll(k).length===1);}
  function policy(u,m,type,main,body){
    if(taskPolicy)return taskPolicy(u,m,type,main,body);
    const doc=type==='Document' && main, xhr=main && ['XHR','Fetch'].includes(type);
    if(u.origin===AUTH){
      if(m==='GET' && !doc && u.pathname.startsWith('/resources/'))return true;
      if(!doc)return false;
      if(m==='GET' && !state && authorization(u,client,CALLBACK,HOME)){state=u.searchParams.get('state');return true;}
      if(!state)return false;
      if(m==='GET' && redeem===u.href){redeem=null;return true;}
      if(m==='GET' && tab && (firstUse && ['CONFIGURE_TOTP','UPDATE_PASSWORD','VERIFY_EMAIL'].some(x=>scoped(u,x)) ||
        u.pathname===IDP+'authenticate' && one(u.searchParams,'tab_id',tab) && one(u.searchParams,'client_id',client)))return true;
      if(m==='POST' && armed===u.href){armed=null;return true;}
      return false;
    }
    if(u.origin===EDGE)return doc && m==='GET' && (state && validCallback(u,state) || session && u.href===SESSION);
    if(u.origin!==APP || !main)return false;
    if(m==='GET')return doc ? u.href===HOME || role!=='visitor' && u.pathname==='/login' && !u.search :
      role!=='visitor' && (u.pathname.startsWith('/assets/') || ['/favicon.ico','/api/v1/users/profile','/api/v1/chores/'].includes(u.pathname));
    if(xhr && native && m==='POST' && u.href===APP+'/api/v1/auth/login'){native=false;return true;}
    return false;
  }
  return {scoped,callback:u=>validCallback(u,state),status:()=>need(!badWrite && !armed && !native && !redeem),
    policy(...args){const ok=policy(...args);if(!ok && !['GET','HEAD'].includes(args[1]))badWrite=true;return ok;},
    form(key,url){const u=parsed(url);need(!armed && !spent.has(key) && (key==='password'||key==='otp'?authn(url):scoped(u,key)));
      if(key!=='password')need(firstUse ? key!=='otp' : key==='otp');
      if(!tab)tab=u.searchParams.get('tab_id');need(one(u.searchParams,'tab_id',tab));spent.add(key);armed=url;},
    redeem(url){const u=parsed(url);need(firstUse && !redeem && !spent.has('mail') && spent.has('UPDATE_PASSWORD') && spent.has('CONFIGURE_TOTP') &&
      u.origin===AUTH && u.pathname===IDP+'action-token' && one(u.searchParams,'client_id',client) && u.searchParams.getAll('key').length===1);
      spent.add('mail');redeem=url;},session(){session=true;},native(){need(role!=='visitor' && !native && !spent.has('native'));spent.add('native');native=true;},
    tasks(fn){need(!taskPolicy && spent.has('native'));taskPolicy=fn;}};
}
async function signIn(page,g,role,a,first,ask){
  const r=await page.goto(HOME,{waitUntil:'domcontentloaded'});
  need(r?.status()===200 && authorization(parsed(page.url()),client,CALLBACK,HOME));
  const password=await ask(first?'initial':'original');need(hex(password));
  await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:a.login,password},url=>g.form('password',url));
  let finish;
  if(first){
    const seen=new Set();
    for(let i=0;i<2;i++){
      const form=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');await form.waitFor();
      const id=await form.getAttribute('id'),change=id==='kc-passwd-update-form',exec=change?'UPDATE_PASSWORD':'CONFIGURE_TOTP';
      need(!seen.has(exec) && (change || id==='kc-totp-settings-form'));seen.add(exec);
      let fields;
      if(change){const value=await ask('replacement');need(hex(value)&&value!==password);fields={'password-new':value,'password-confirm':value};}
      else {const manual=page.locator('a#mode-manual'),url=parsed(new URL(await manual.getAttribute('href'),page.url()).href);
        need(g.scoped(url,exec)&&one(url.searchParams,'mode','manual'));await manual.click();await page.waitForURL(url.href);
        const seed=(await page.locator('#kc-totp-secret-key:visible').innerText()).replace(/\s+/g,'').toUpperCase();
        need(/^[A-Z2-7]{16,128}$/.test(seed));fields={totp:await ask('enroll',{seed})};}
      await nativeSubmit(page,'#'+id,page.url(),url=>g.scoped(parsed(url),exec),fields,url=>g.form(exec,url));
    }
    await page.waitForURL(u=>g.scoped(u,'VERIFY_EMAIL'));await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
    need((await page.locator('p.instruction').allInnerTexts()).some(t=>t.split(/\s+/).some(w=>w.replace(/[.,;]$/,'')===a.email)));
    const url=await ask('redeem');g.redeem(url);finish=()=>page.goto(url,{waitUntil:'domcontentloaded'});
  } else {
    const otp=page.locator('#kc-otp-login-form');await otp.waitFor(); const doc=page.url(),url=await otp.evaluate(f=>f.action);
    need(authn(url));const value=await ask('otp');need(/^\d{6}$/.test(value));
    finish=()=>nativeSubmit(page,'#kc-otp-login-form',doc,s=>s===url,{otp:value},s=>g.form('otp',s));
  }
  const [back]=await Promise.all([page.waitForResponse(r=>r.url()===HOME && r.frame()===page.mainFrame() &&
    r.request().isNavigationRequest() && r.request().redirectedFrom() && g.callback(parsed(r.request().redirectedFrom().url()))),finish()]);
  const cb=await back.request().redirectedFrom().response();need([302,303,307].includes(cb.status()) && await cb.headerValue('location')===HOME);
  need(back.status()===(role==='visitor'?403:200));g.session();
  const auth=await page.goto(SESSION,{waitUntil:'commit'});need(auth?.url()===SESSION && !auth.request().redirectedFrom() && !auth.fromServiceWorker());
  const h={};for(const k of ['user','groups','email','preferred-username'])h[k]=await auth.headerValues('x-auth-request-'+k);
  sameSubject(role,a,auth.status(),h);
  const app=await page.goto(HOME,{waitUntil:'domcontentloaded'});need(app?.url()===HOME && !app.request().redirectedFrom());
  if(role==='visitor'){need(app.status()===403 && page.url()===HOME && !await page.locator('input[name=password]').count());return;}
  need(app.status()===200 && parsed(page.url()).origin===APP);
  const pass=await ask('native');need(hex(pass)&&pass!==password);
  await page.locator('input[name=username]').fill(a.login);await page.locator('input[name=password]').fill(pass);g.native();
  const reply=(path,m)=>page.waitForResponse(r=>r.url()===APP+path && r.request().method()===m &&
    ['xhr','fetch'].includes(r.request().resourceType()) && r.frame()===page.mainFrame() && !r.fromServiceWorker());
  const [login,list]=await Promise.all([reply('/api/v1/auth/login','POST'),reply('/api/v1/chores/','GET'),
    page.getByRole('button',{name:/^(log in|sign in)$/i}).click()]);need(login.status()===200 && list.status()===200 && Array.isArray((await list.json()).res));
}
module.exports={signIn,loginGate,sameSubject,origins:[AUTH,EDGE,APP]};

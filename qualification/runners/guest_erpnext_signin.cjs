'use strict';
const {need,parsed,one,nativeSubmit}=require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback}=require('./guest_searxng.cjs');
const {AUTH,EDGE,ERP,pin,verifyGroups}=require('./guest_erpnext_contract.cjs');
const entry=ERP+'/login', callback=EDGE+'/oauth2/callback', session=EDGE+'/oauth2/auth';
const required='/realms/p0v3/login-actions/required-action', authenticate='/realms/p0v3/login-actions/authenticate';
const opaque=x=>typeof x==='string'&&/^[A-Za-z0-9._~+/=-]{1,4096}$/.test(x);
const actions=['UPDATE_PASSWORD','CONFIGURE_TOTP'];
function edgeGate(first,app){
  let stage='entry',state,tab,armed,manual,redeem,redeemed=false;
  const used=new Set(),visited=new Set(); let posts=0, refusedWrite=false;
  const sameTab=u=>u.origin===AUTH && one(u.searchParams,'client_id','p0v3-edge') && one(u.searchParams,'tab_id',tab);
  const action=(u,kind)=>sameTab(u)&&u.pathname===required&&one(u.searchParams,'execution',kind) && [...u.searchParams.keys()].every(k=>['client_id','tab_id','execution','client_data','session_code','mode'].includes(k)&&u.searchParams.getAll(k).length===1&&opaque(u.searchParams.get(k)));
  function policy(u,m,t,main,body){
    const doc=main&&t==='Document';
    if(stage==='app' && u.origin===ERP)return app.policy(u,m,t,main,body);
    if(doc&&m==='GET'&&u.href===entry&&stage==='entry'){stage='authorize';return true;}
    if(stage==='authorize' && m==='GET'&&doc&&authorization(u,'p0v3-edge',callback,entry)){state=u.searchParams.get('state');stage='forms';return true;}
    if(u.origin===AUTH && t!=='Document' && m==='GET' && /^\/resources\//.test(u.pathname))return true;
    if(stage==='forms'&&doc){
      if(m==='POST'&&u.href===armed){armed=null;posts++;return true;}
      if(m==='GET'&&u.href===manual){manual=null;return true;}
      if(m==='GET'&&u.href===redeem){redeem=null;redeemed=true;return true;}
      const kind=u.searchParams.get('execution');
      if(first && m==='GET' && !visited.has(kind) && !u.searchParams.has('mode') && action(u,kind) &&
          (actions.includes(kind) || kind==='VERIFY_EMAIL'&&used.size===2)){visited.add(kind);return true;}
      if(m==='GET' && sameTab(u) && u.pathname===authenticate && posts===1 && !first)return true;
      if(m==='GET' && posts===(first?3:2) && (!first||redeemed) && validCallback(u,state)){stage='callback';return true;}
    }
    if(stage==='callback' && m==='GET'&&doc&&u.href===entry){stage='returned';return true;}
    if(stage==='returned' && u.origin===ERP && m==='GET' && t!=='Document' && u.pathname.startsWith('/assets/'))return true;
    if(stage==='returned' && m==='GET'&&doc&&u.href===session){stage='check';return true;}
    return false;
  }
  return {action,
    policy(u,m,...args){let ok=false;try{ok=policy(u,m,...args);}finally{if(!ok&&!['GET','HEAD'].includes(m))refusedWrite=true;}return !!ok;},
    done(){need(stage==='app'&&!refusedWrite&&!armed);app.done();},
    armAuth(url){const u=parsed(url);need(stage==='forms'&&!armed&&authn(url)&&posts<(first?1:2));if(!tab)tab=u.searchParams.get('tab_id');need(sameTab(u));armed=url;},
    armAction(url,kind){const u=parsed(url);need(stage==='forms'&&first&&!armed&&posts>0&&action(u,kind)&&actions.includes(kind)&&!used.has(kind)&&!u.searchParams.has('mode')&&opaque(u.searchParams.get('session_code')));armed=url;used.add(kind);},
    manual(url){const u=parsed(url);need(first&&stage==='forms'&&!manual&&action(u,actions[1])&&one(u.searchParams,'mode','manual'));manual=url;},
    redeem(url){const u=parsed(url);need(stage==='forms'&&first&&used.size===2&&!redeemed&&!redeem&&u.origin===AUTH&&u.pathname==='/realms/p0v3/login-actions/action-token'&&one(u.searchParams,'client_id','p0v3-edge')&&(!u.searchParams.has('tab_id')||one(u.searchParams,'tab_id',tab))&&u.searchParams.getAll('key').length===1&&/^[\w-]+\.[\w-]+\.[\w-]+$/.test(u.searchParams.get('key')));redeem=url;},
    returned(u){return validCallback(u,state);},
    checked(role,a,status,h){need(stage==='check');verifyGroups(role,a,status,h);stage='app';}
  };
}
async function signIn(page,g,phase,role,a,grant){
  const first=phase==='install', reply=await page.goto(entry,{waitUntil:'domcontentloaded'});
  need(reply?.status()===200 && reply.request().redirectedFrom()?.url()===entry && authorization(parsed(page.url()),'p0v3-edge',callback,entry));
  const password=await grant(role,first?'temporary':'returning');need(pin(password));
  await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:a.login,password},g.armAuth);
  let finish,finishSource;
  if(first){
    const seen=new Set();
    for(let i=0;i<2;i++){
      const form=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible'); await form.waitFor();
      const id=await form.getAttribute('id'),kind=id==='kc-passwd-update-form'?actions[0]:actions[1];need(!seen.has(kind));seen.add(kind);
      let values;
      if(kind===actions[0]){const value=await grant(role,'replacement');need(pin(value)&&password!==value);values={'password-new':value,'password-confirm':value};}
      else {
        need(id==='kc-totp-settings-form');const link=page.locator('a#mode-manual'),url=new URL(await link.getAttribute('href'),page.url()).href;
        g.manual(url);await link.click();need(page.url()===url);
        const seed=(await page.locator('#kc-totp-secret-key:visible').innerText()).replace(/\s+/g,'');need(/^[A-Z2-7]{16,128}$/.test(seed));
        const value=await grant(role,'enroll-totp',seed);need(/^\d{6}$/.test(value));values={totp:value};
      }
      await nativeSubmit(page,'#'+id,page.url(),u=>g.action(parsed(u),kind),values,u=>g.armAction(u,kind));
    }
    await page.waitForURL(u=>g.action(u,'VERIFY_EMAIL'));await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
    need((await page.locator('p.instruction').allInnerTexts()).some(s=>s.split(/[\s,;]+/).some(w=>w.replace(/\.$/,'')===a.email)));
    const link=await grant(role,'redeem-mail');g.redeem(link);finishSource=link;finish=()=>page.goto(link,{waitUntil:'domcontentloaded'});
  } else {
    const form=page.locator('#kc-otp-login-form');await form.locator('input[name=otp]:visible').waitFor();const url=await form.evaluate(f=>f.action);need(authn(url));
    const otp=await grant(role,'original-otp');need(/^\d{6}$/.test(otp));finishSource=url;finish=()=>nativeSubmit(page,'#kc-otp-login-form',page.url(),s=>s===url,{otp},g.armAuth);
  }
  const [r]=await Promise.all([page.waitForResponse(r=>r.url()===entry && r.frame()===page.mainFrame() && r.request().redirectedFrom() && g.returned(parsed(r.request().redirectedFrom().url()))),finish()]);
  need(r.status()===200);const callbackRequest=r.request().redirectedFrom(),cb=await callbackRequest.response();
  need([302,303,307].includes(cb.status())&&await cb.headerValue('location')===entry);
  const source=callbackRequest.redirectedFrom();need(source?.url()===finishSource && source.method()===(first?'GET':'POST') && source.frame()===page.mainFrame());
  const replyFrom=await source.response();need([302,303,307].includes(replyFrom?.status()) && await replyFrom.headerValue('location')===callbackRequest.url());
  const check=await page.goto(session,{waitUntil:'commit'});need(check?.url()===session&&!check.request().redirectedFrom()&&!check.fromServiceWorker());
  const h={};for(const k of ['user','preferred-username','email','groups'])h[k]=await check.headerValues('x-auth-request-'+k);
  g.checked(role,a,check.status(),h);return password;
}
module.exports={edgeGate,signIn};

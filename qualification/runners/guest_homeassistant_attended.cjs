'use strict';
// Used only in the physically attended, dedicated display after a verified OPEN.
// All clicks below are issuer login/required actions; no HA wizard or user management click.
const {need,freshHome,nativeSubmit}=require('./guest_multi_origin.cjs');
const {authn,authorization}=require('./guest_searxng.cjs');
const {edgeGate}=require('./guest_homeassistant_browser.cjs');
const {manualSetup}=require('./guest_homeassistant_human.cjs');
const {HOME,SESSION,edge,identity}=require('./guest_homeassistant_contract.cjs');
const {socketURL,readType}=require('./guest_homeassistant_socket.cjs');
const AUTH='https://auth.p0.home.arpa',CB='https://keycloak-auth.p0.home.arpa/oauth2/callback',entry=HOME+'/';
function enrollment(){
  let tab,armed,link,used=false;const posted=new Set();
  function matches(u,step){return u.origin===AUTH && u.pathname==='/realms/p0v3/login-actions/required-action' &&
    [['client_id','p0v3-edge'],['execution',step],['tab_id',tab]].every(([k,v])=>u.searchParams.getAll(k).length===1 && u.searchParams.get(k)===v) &&
    [...u.searchParams].every(([k,v])=>['client_id','execution','tab_id','session_code','mode','client_data'].includes(k) && u.searchParams.getAll(k).length===1 && /^[A-Za-z0-9._~+/=-]{1,4096}$/.test(v));}
  return {bind(t){need(!tab && /^[A-Za-z0-9._~-]{1,128}$/.test(t));tab=t;},matches,
    arm(url,step){need(!armed && !posted.has(step) && matches(new URL(url),step));armed=url;},link(url){const u=new URL(url);need(!link && !used && u.origin===AUTH && u.pathname==='/realms/p0v3/login-actions/action-token' && posted.size===2 && u.searchParams.get('client_id')==='p0v3-edge');link=url;},redeemed:()=>used,
    hop(u,m){if(m==='GET' && u.href===link && !used){used=true;link=null;return true;}
      const s=u.searchParams.get('execution');if(!['VERIFY_EMAIL','UPDATE_PASSWORD','CONFIGURE_TOTP'].includes(s) || !matches(u,s) || posted.has(s) || used)return false;
      if(m==='GET')return s!=='VERIFY_EMAIL' || posted.size===2;
      if(m==='POST' && u.href===armed){armed=null;posted.add(s);return true;}return false;}};
}
async function enroll(page,g,s,a,role,ask){
  const r=await page.goto(entry,{waitUntil:'domcontentloaded'});need(r.status()===200 && r.request().redirectedFrom()?.url()===entry && authorization(new URL(page.url()),'p0v3-edge',CB,entry));
  await page.locator('#kc-form-login').waitFor();await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:a.login,password:await ask(role,'initial-login')},g.arm);
  const seen=new Set();for(let i=0;i<2;i++){
    const form=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');await form.waitFor();const id=await form.getAttribute('id');
    const pass=id==='kc-passwd-update-form',step=pass?'UPDATE_PASSWORD':'CONFIGURE_TOTP';need(!seen.has(step) && (pass || id==='kc-totp-settings-form'));seen.add(step);
    const ok=url=>s.matches(new URL(url),step);need(ok(await form.evaluate(f=>f.action)));let fields;
    if(pass){const p=await ask(role,'new-password');fields={'password-new':p,'password-confirm':p};}
    else {const a=page.locator('a#mode-manual');need(ok(new URL(await a.getAttribute('href'),page.url()).href));await a.click();
      const seed=(await page.locator('#kc-totp-secret-key:visible').innerText()).replace(/\s/g,'').toUpperCase();need(/^[A-Z2-7]{16,128}$/.test(seed));fields={totp:await ask(role,'enroll-totp',{seed})};}
    await nativeSubmit(page,'#'+id,page.url(),ok,fields,url=>s.arm(url,step));
  }
  await page.waitForURL(u=>s.matches(u,'VERIFY_EMAIL'));await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
  const expected=a.login+(role==='owner'?'@p0.invalid':'@p0.home.arpa');
  need((await page.locator('p.instruction').allInnerTexts()).some(t=>t.split(/[\s,;]+/).some(w=>w.replace(/\.$/,'')===expected)));
  const url=await ask(role,'redeem-mail');s.link(url);
  const [back]=await Promise.all([page.waitForResponse(r=>r.url()===entry && r.request().frame()===page.mainFrame() &&
    r.request().isNavigationRequest() && r.request().redirectedFrom() && g.callback(new URL(r.request().redirectedFrom().url()))),page.goto(url,{waitUntil:'commit'})]);
  const callback=back.request().redirectedFrom(),redeem=callback.redirectedFrom();need((back.status()===200 || back.status()===302) && redeem?.url()===url &&
    !redeem.redirectedFrom() && [302,303,307].includes((await redeem.response()).status()) && await (await callback.response()).headerValue('location')===entry);
  const response=await page.goto(SESSION,{waitUntil:'commit'});need(response.url()===SESSION && !response.request().redirectedFrom() && !response.fromServiceWorker());
  const h={};for(const k of ['user','preferred-username','email','groups'])h[k]=await response.headerValues('x-auth-request-'+k);
  edge(role,a,response.status(),h);
}
async function attended(browser,p,ask){
  need(p.phase==='install');const observe=manualSetup(p.root,'install','homereader');let owner,regular;
  for(const role of ['owner','regular']){
    const a={login:role==='owner'?'labowner':'homereader',subject:p.subjects[role]};let page,verified=false,bad=false,active=true;
    const seen=new Set(),acked=new Set();const setup=enrollment();
    const g=edgeGate({policy(u,m,t,main,body){
      if(!verified || role!=='owner' || !main || u.origin!==HOME || u.searchParams.has('external_auth'))return false;
      if(m==='GET')return (!u.search && ['/', '/onboarding.html','/lovelace/0','/config','/config/users','/api/onboarding','/manifest.json','/auth/providers'].includes(u.pathname)) ||
        (t!=='Document' && /^\/(?:frontend_latest|frontend_es5|static|translations|auth\/translations)\//.test(u.pathname));
      if(m!=='POST' || !['XHR','Fetch'].includes(t) || typeof body!=='string' || body.length>8192)return false;
      if(u.href===HOME+'/auth/token'){const q=new URLSearchParams(body);return q.get('client_id')===entry && q.get('grant_type')==='authorization_code' && !!q.get('code');}
      if(page.url()!==HOME+'/onboarding.html' || seen.has(u.href))return false;
      if(u.pathname.endsWith('/users') && JSON.parse(body).username!==a.login)return false;
      observe.beforeWizardPost(page.url(),u.href);seen.add(u.href);return true;
    }},setup);
    const connect=ws=>{
      if(!active || !verified || role!=='owner' || ws.url()!==socketURL){bad=true;return ws.close();}
      const server=ws.connectToServer();let auth=false,pending=null;let queue=Promise.resolve();
      function stop(){bad=true;ws.close();server.close();}
      server.onMessage(raw=>{try{need(typeof raw==='string' && raw.length<1048576);for(const f of [].concat(JSON.parse(raw))){
        if(f.type==='auth_ok'){need(f.ha_version==='2026.10.4');auth=true;}
        if(pending!==null && f.type==='result' && f.id===pending){observe.afterUserReply(f);pending=null;if(f.result?.user?.id)regular=f.result.user.id;}
      }ws.send(raw);}catch(_){stop();}});
      ws.onMessage(raw=>{queue=queue.then(async()=>{need(active && !bad && typeof raw==='string' && raw.length<=65536);const f=JSON.parse(raw);
        if(f.type==='auth')need(!auth && typeof f.access_token==='string');else{need(auth && Number.isSafeInteger(f.id) && f.id>0);
          if(f.type==='config/auth/create' || f.type==='config/auth_provider/homeassistant/create'){
            need(!pending && acked.size===4);const u=await page.evaluate(()=>{const {id,is_owner,is_admin}=document.querySelector('home-assistant').hass.user;return {id,is_owner,is_admin};});
            identity('owner',u.id,u);owner=u.id;observe.beforeUserFrame(page.url(),owner,u,f);pending=f.id;
          }else need(readType(f.type) || f.type==='supported_features');}
        server.send(raw);}).catch(stop);});
    };
    await freshHome(browser,g.policy,async pg=>{
      page=pg;await enroll(page,g,setup,a,role,ask);verified=true;if(role!=='owner')return;
      page.on('response',r=>{if(seen.has(r.url()) && r.request().method()==='POST' && r.request().frame()===page.mainFrame() && !r.request().redirectedFrom() && !r.fromServiceWorker()){
        if(r.ok())acked.add(r.url());else bad=true;}});
      await page.goto(entry,{waitUntil:'domcontentloaded'}); // Human operates every HA form from here.
      const end=Date.now()+480000;while(Date.now()<end && !bad){
        if(regular && owner){try{if(observe.regularId()===regular)break;}catch(_){/* credential acknowledgement still outstanding */}}
        await new Promise(r=>setTimeout(r,250));
      }
      need(!bad && acked.size===4 && regular===observe.regularId() && owner!==regular);
    },connect,true);active=false;need(!bad);
  }
  return {owner:{haId:owner},regular:{haId:regular}};
}
module.exports={attended,enrollment};

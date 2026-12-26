'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Drive the native HA authorization flow and the issuer's visible first-use
// screens. Only the public identity witness and bounded outcomes leave the site.
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {launch,home,credential,issuerStep,returningStep,issuer:auth}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {historyReadback}=require('./history.cjs');
const {reprompt,selectSiteAccount}=require('./reprompt.cjs');
const {markClient}=require('../../full_stack/client-stage.cjs');
const callback='/auth/oidc/callback';
const {fixture,mailbox}=require('../../journey_core/fixtures.cjs');
const {cast,roles}=fixture('homeassistant');
const dash=cast?`/${cast}-controls/hall`:'/house-controls/hall';
const entity=(name)=>`input_boolean.${cast?cast+'_':''}${name}`;
const hall=entity('hall_switch'),porch=entity('porch_lamp');
const phoneReturn=process.env.PW_CA_RETURN_PHONE==='homeassistant.phone-trigger';
if(phoneReturn)assert.equal(process.argv[1],path.join(__dirname,'paired-sso.cjs'));
const returning=phoneReturn||(process.argv[1]===path.join(__dirname,'installed.cjs')&&process.argv[2]==='returning');
const grant=returning?JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'grant.json'),'utf8')):null;
const record=grant?grant.binding.people:JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'home-ids'),'utf8'));
function principal(role){return grant?grant[role]:credential(role,'issuer');}
const states={owner:{},reader:{},outsider:{}};
if(grant){
  assert.equal(cast,phoneReturn?'phone':'web');assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
  assert.equal(grant.binding.journey,phoneReturn?'homeassistant.phone-trigger':'homeassistant.toggle-virtual');
  for(const [role,user] of Object.entries(roles)){
    const actor=grant[role];assert.equal(actor.user,user);assert.equal(actor.subject,record[role].sub);
    states[role]={password:actor.password,secret:actor.secret,singleLogin:true};
  }
}
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
function check(ok,msg){if(!ok)throw Error(msg);}
async function context(browser){const c=await browser.newContext({serviceWorkers:'block'});
  await c.route('**/*',r=>[home,auth].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
async function member(p){return p.evaluate(()=>{const u=document.querySelector('home-assistant')?.hass?.user;return u?{id:u.id,owner:u.is_owner,admin:u.is_admin,name:u.name}:null;});}
// The first owner lands in the shipped onboarding wizard after OIDC. A callback
// alone is not a usable session. Never enter a real address or enable data sharing.
async function ownerWizard(p){
  const done=()=>p.evaluate(async()=>{const r=await fetch('/api/onboarding',{cache:'no-store'});if(!r.ok)throw Error('onboarding status unavailable');return Object.fromEntries((await r.json()).map(s=>[s.step,s.done]));});
  const start=await done();assert.equal(start.user,true);
  assert.deepEqual(start,{user:true,core_config:false,analytics:false,integration:false});
  await p.waitForFunction(()=>document.querySelector('ha-onboarding')?.hass?.user?.is_owner===true);
  // Operator fixture setup only: use the signed-in wizard's Core client, not a
  // bearer handoff. Keep the private site's configured location and do not enroll
  // in analytics. The shipped final button handles Core's client handoff itself.
  await p.evaluate(async owner=>{const h=document.querySelector('ha-onboarding').hass;
    if(h.user.id!==owner||!h.user.is_owner)throw Error('wrong wizard owner');
    await h.callApi('POST','onboarding/core_config',{});
    await h.callApi('POST','onboarding/analytics',{});
  },record.owner.id);
  const configured=await done();assert.deepEqual(configured,{user:true,core_config:true,analytics:true,integration:false});
  await p.reload({waitUntil:'domcontentloaded'});
  const finish=p.locator('ha-onboarding onboarding-integrations .footer ha-button');
  await finish.waitFor();assert.equal(await finish.count(),1);assert.equal(new URL(p.url()).origin,home);
  await finish.click();
}
function observe(p){
  let oidc=false,callbackStatus=0,passwordPosts=0,nativePassword=false;
  p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;
    if(r.isNavigationRequest()&&u.origin===auth&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth')oidc||=
      q.get('client_id')==='homeassistant-web'&&q.get('response_type')==='code'&&q.get('redirect_uri')===home+callback&&q.get('code_challenge_method')==='S256'&&/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')||'')&&!!q.get('nonce')&&!!q.get('state');
    if(u.origin===auth&&u.pathname.includes('/login-actions/')&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))passwordPosts++;
    if(u.origin===home&&u.pathname.startsWith('/auth/login_flow')&&r.method()==='POST'){try{const b=r.postDataJSON();if(b?.password||b?.handler?.[0]==='homeassistant')nativePassword=true;}catch{}}
  });
  p.on('response',r=>{const u=new URL(r.url());if(r.request().isNavigationRequest()&&u.origin===home&&u.pathname===callback&&u.searchParams.has('code')&&u.searchParams.has('state'))callbackStatus=r.status();});
  return ()=>({s256:oidc,callbackStatus,passwordPosts,nativePassword});
}
async function enter(c,role,{warm=false,mark=()=>{}}={}){
  const p=await c.newPage(),id=principal(role);assert.equal(id.user,roles[role]);p.setDefaultTimeout(supervision.limit(16000));
  const witness=observe(p);let onboarded=false,selected=false;
  await p.goto(home+(!cast&&role==='owner'?'/':dash),{waitUntil:'domcontentloaded'});
  for(let i=0;i<supervision.polls(320);i++){
    const u=new URL(p.url());
    if(u.origin===auth){if(warm&&await p.locator('#password').isVisible())throw Error('warm destination prompted for a password');if(!warm){if(grant)await returningStep(p,id.user,states[role]);else await issuerStep(p,role,id,states[role],home);}}
    else if(u.origin===home){
      const {callbackStatus}=witness();
      if(role==='outsider'&&callbackStatus===403)break;
      if(await p.locator('input[type=password]:visible').count())throw Error('native password form at SSO destination');
      if(!cast&&role==='owner'&&callbackStatus===302&&u.pathname==='/onboarding.html'&&!onboarded){await ownerWizard(p);onboarded=true;}
      if(callbackStatus){
        // The callback redirect may replace the JS context between reading
        // the URL and observing the signed-in user. Only repeat this read.
        try{if(await member(p))break;}
        catch(e){if(!/execution context was destroyed|cannot find context/i.test(e.message))throw e;}
      }else if(!selected&&u.pathname==='/auth/authorize')selected=await selectSiteAccount(p);
    }else throw Error('unexpected authorization origin');
    await delay(250);
  }
  const {s256,callbackStatus,passwordPosts,nativePassword}=witness();
  console.log('HA OIDC',role,JSON.stringify({...witness(),warm}));
  check(s256&&!nativePassword&&(warm?passwordPosts===0:passwordPosts>0),'authorization witness');
  if(grant&&!warm)assert(passwordPosts===1&&states[role].submitted&&states[role].otpSubmitted);
  if(role==='outsider') {
    assert.equal(callbackStatus,403);
    // The response event precedes document commitment. Never probe the
    // departing authorization page or repeat an ambiguous login.
    mark('excluded-document');
    await p.waitForURL(u=>u.origin===home&&u.pathname===callback&&!!u.searchParams.get('code')&&!!u.searchParams.get('state'),{waitUntil:'domcontentloaded'});
    assert.equal(witness().callbackStatus,403);
    assert.equal(await member(p),null);return p;
  }
  assert([302,303,307].includes(callbackStatus));const u=await member(p);
  if(!u){
    const location=new URL(p.url());const routes=['/','/auth/authorize','/auth/callback','/onboarding.html','/lovelace/0',dash];
    const labels=['Start over','Log in','Next','Continue','Create my smart home','Finish','Site account','Login aborted'];
    const visible=[];for(const l of labels)if(await p.getByText(l,{exact:true}).first().isVisible())visible.push(l);
    console.log('HA post-callback screen',JSON.stringify({route:routes.includes(location.pathname)?location.pathname:'other',app:location.origin===home,visible,
      elements:await p.evaluate(()=>['home-assistant','ha-onboarding','ha-authorize','ha-auth-flow','ha-auth-form'].filter(t=>document.querySelector(t)))}));
    throw Error('no signed-in Home Assistant page');
  }
  const administrative=!cast&&role==='owner';
  const name=cast?`House ${cast} ${role==='owner'?'observer':'resident'}`:administrative?'House owner':'House resident';
  assert.deepEqual(u,{id:record[role].id,owner:administrative,admin:administrative,name});
  return p;
}
async function provision(browser){
  if(cast)throw Error('shared case must not call the owner setup');
  const c=await context(browser);try{const p=await enter(c,'owner');
    await p.evaluate(async residentId=>{
      const h=document.querySelector('home-assistant').hass;if(!h.user.is_owner)throw Error('setup requires the commissioned owner');
      const steps=await fetch('/api/onboarding').then(r=>r.json());if(steps.find(v=>v.step==='user')?.done!==true)throw Error('prebound owner missing');
      if(!['core_config','integration','analytics'].every(s=>steps.some(v=>v.step===s&&v.done===true)))throw Error('unfinished owner onboarding');
      const users=await h.callWS({type:'config/auth/list'});
      if(!users.some(u=>u.id===residentId&&!u.is_owner&&u.is_active&&u.group_ids.length===1&&u.group_ids[0]==='system-users'))throw Error('resident not in owner list');
      await h.callWS({type:'input_boolean/create',name:'Hall switch'});await h.callWS({type:'input_boolean/create',name:'Porch lamp'});
      await h.callApi('POST','config/automation/config/porch_rule',{alias:'Turn on the porch lamp',triggers:[{trigger:'state',entity_id:'input_boolean.hall_switch',from:'off',to:'on'}],actions:[{action:'input_boolean.turn_on',target:{entity_id:'input_boolean.porch_lamp'}}],mode:'single'});
      await h.callWS({type:'lovelace/dashboards/create',url_path:'house-controls',title:'House controls',show_in_sidebar:true,require_admin:false});
      await h.callWS({type:'lovelace/config/save',url_path:'house-controls',config:{views:[{title:'Hall',path:'hall',cards:[{type:'entities',title:'House controls',show_header_toggle:false,entities:['input_boolean.hall_switch','input_boolean.porch_lamp']}]}]}});
    },record.reader.id);
  }finally{await c.close();}
}
async function lamp(p){return p.evaluate(([hall,porch])=>{const s=document.querySelector('home-assistant').hass.states;return {hall:s[hall]?.state,lamp:s[porch]?.state,at:s[porch]?.last_changed};},[hall,porch]);}
async function trigger(p,mark=()=>{}){
  mark('initial-dashboard');await p.getByText('Hall switch',{exact:true}).first().waitFor();
  const before=await lamp(p);assert.equal(before.hall,'off');assert.equal(before.lamp,'off');
  mark('trigger');await p.locator('hui-toggle-entity-row').filter({hasText:'Hall switch'}).locator('ha-switch').click();
  return before;
}
async function liveTransition(p,before,mark=()=>{}){
  mark('live-transition');await p.waitForFunction(ids=>ids.every(id=>document.querySelector('home-assistant')?.hass?.states[id]?.state==='on'),[hall,porch]);
  const after=await lamp(p);assert(Date.parse(after.at)>Date.parse(before.at));return after;
}
async function transition(p,before,mark=()=>{}){
  const after=await liveTransition(p,before,mark);
  mark('recorder-readback');await historyReadback(await p.context().newPage(),porch)(home,after.at);
  return after;
}
async function evidence(p,before,mark=()=>{}){
  const after=await transition(p,before,mark);
  mark('native-denial');const code=await p.evaluate(async()=>{const h=document.querySelector('home-assistant').hass;try{await h.callWS({type:'config/auth/list'});return 'allowed';}catch(e){return e.code;}});assert.equal(code,'unauthorized');return {at:after.at,userList:code};}
async function controls(browser,at,mark=()=>{}){
  const c=await context(browser);try{
    const reader=grant?{...states.reader,submitted:false,otpSubmitted:false}:states.reader;
    mark('reader-account');const a=await accountPage(c,principal('reader'),reader,false,{role:'reader',email:mailbox(roles.reader)});assert.equal(a.subject,record.reader.sub);
    mark('warm-readback');const p=await enter(c,'reader',{warm:true});
    mark('warm-dashboard');await p.getByText('Hall switch',{exact:true}).first().waitFor();
    mark('warm-state');await p.waitForFunction(ids=>ids.every(id=>document.querySelector('home-assistant')?.hass?.states[id]?.state==='on'),[hall,porch]);
    mark('warm-timestamp');assert.equal((await lamp(p)).at,at);
    mark('excluded-account');const ex=await context(browser);try{const outsider=await accountPage(ex,principal('outsider'),states.outsider,!grant,{role:'outsider',email:mailbox(roles.outsider)});assert.equal(outsider.subject,record.outsider.sub);mark('excluded-callback');const refused=await enter(ex,'outsider',{warm:true,mark});
      mark('excluded-api');assert.equal(await refused.evaluate(async()=>(await fetch('/api/',{redirect:'error'})).status),401);
      mark('excluded-providers');const providers=await refused.evaluate(async()=>{const r=await fetch('/auth/providers');const v=await r.json();return [r.status,v.providers.map(p=>p.type)];});assert.deepEqual(providers,[200,[]]);
    }finally{await ex.close();}
    if(grant)await resetControls(p,at);
    mark('issuer-signout');await logout(a.page);
    mark('native-session-retention');await p.reload();await p.getByText('Hall switch',{exact:true}).first().waitFor();assert.equal((await member(p)).id,record.reader.id);
    mark('open-native-signout');await p.goto(home+'/profile');const sign=p.locator('ha-panel-profile').getByText('Log out',{exact:true});await sign.click();
    mark('confirm-native-signout');const confirm=p.locator('dialog-box ha-button[slot="primaryAction"]').filter({hasText:/^\s*log out\s*$/i});await confirm.click();
    mark('native-session-ended');await p.waitForFunction(()=>!document.querySelector('home-assistant')?.hass?.user);
    await reprompt(c,dash,observe,mark);
    return {residentSubject:a.subject,nativeId:record.reader.id,excludedCallback:403,excludedApi:401,nativeProvider:false,separateSignouts:true};
  }finally{await c.close();}
}
async function run(){let stage;const mark=step=>{stage=step;markClient('homeassistant',step);};mark('setup');const browser=await launch(home);
  try{if(!cast)await provision(browser);mark('resident-signin');const c=await context(browser);const step=require('../../journey_core/progress.cjs').journey('homeassistant.toggle-virtual');
    const p=await step('reader',()=>enter(c,'reader'));const before=await step('trigger',()=>trigger(p,mark));
    let e;
    if(cast){
      mark('observer-signin');const independent=await context(browser);try{assert.notEqual(record.owner.id,record.reader.id);e=await step('automation',async()=>evidence(await enter(independent,'owner'),before,mark));}
      finally{await independent.close();}
    }else e=await step('automation',()=>evidence(p,before,mark));
    await require('../../journey_core/review.cjs')(p,home);
    await c.close();const checks=await step('controls',()=>controls(browser,e.at,mark));step.finish();
    console.log(JSON.stringify({journey:'homeassistant-web',mode:'sso',trigger:hall,result:porch,...e,...checks}));
  }catch(e){
    console.error('HA SSO failed:',stage,e.name,(e.stack||'').match(/(?:sso|browser|web|history)\.cjs:\d+/)?.[0]||'');
    const phases=['setup','resident-signin','initial-dashboard','trigger','observer-signin','live-transition','recorder-readback','native-denial','reader-account','warm-readback','excluded-account','excluded-callback','separate-signouts',
      'issuer-signout','native-session-retention','open-native-signout','confirm-native-signout','native-session-ended','fresh-issuer-prompt',
      'reopen-dashboard','check-signed-out-dashboard','choose-site-account','warm-dashboard','warm-state','warm-timestamp','excluded-document','excluded-api','excluded-providers'];
    const at=phases.indexOf(stage);
    process.exitCode=process.env.PW_FULL_FAILURE_STEP==='homeassistant'&&at>=0?40+at:1;
  }finally{await browser.close();}}
async function resetControls(p,at){
  assert(grant&&at);
  for(const [label,id] of [['Hall switch',hall],['Porch lamp',porch]]){
    const before=await lamp(p);assert.equal(before.at,at);
    assert.equal(before.hall,id===hall?'on':'off');assert.equal(before.lamp,'on');
    await p.locator('hui-toggle-entity-row').filter({hasText:label}).locator('ha-switch').click();
    await p.waitForFunction(id=>document.querySelector('home-assistant').hass.states[id].state==='off',id);
  }
  const reset=await lamp(p);assert.equal(reset.hall,'off');assert.equal(reset.lamp,'off');
}
module.exports={context,enter,provision,lamp,transition,evidence,record,states,member,observe,roles,cast,hall,porch,run,principal,phoneReturn,resetControls};
if(require.main===module)run().catch(e=>{console.error('HA SSO launch failed:',e.name);process.exitCode=1;});

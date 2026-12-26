'use strict';
const supervision=require('../../journey_core/progress.cjs');

const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {launch,credential,issuerStep,returningStep,origin:route,issuer:auth}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {clip,sample,seekAndStop,browserResume}=require('./player.cjs');
const {markClient}=require('../../full_stack/client-stage.cjs');
const origin=route('jellyfin'),callback='/p0/media/callback';
const cast={'media-web':'web','media-phone':'phone'}[process.env.PW_CASE_ROSTER];
const roles={owner:'owner',reader:cast?cast+'-viewer':'viewer',outsider:cast?cast+'-visitor':'visitor',nonmember:'excluded'};
const {mailbox}=require('../../journey_core/fixtures.cjs');
const castEmail=role=>mailbox('media'+(cast||'')+role);
const states={owner:{},reader:{},outsider:{},nonmember:{}};
const paired=process.env.PW_CA_RETURN_PHONE==='jellyfin.phone-play';
if(paired)a(cast==='phone'&&process.argv[1]===path.join(__dirname,'paired-sso.cjs')&&!process.env.PW_CA_FRESH);
const installed=paired||process.argv[1]===path.join(__dirname,'installed.cjs');
const grant=paired||installed&&process.argv[2]==='returning'?JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'grant.json'),'utf8')):null;
const subs=grant?grant.binding.people:JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'media-subjects'),'utf8'));
const principal=role=>grant?grant[role]:credential(role,'issuer');
function loginState(role){
  if(!grant)return states[role];
  const {user,subject,password,secret}=grant[role];
  const name={reader:'viewer',outsider:'visitor',nonmember:'excluded'}[role];
  a.equal(user,'media'+cast+name);a.equal(subject,subs[name]);
  return states[role]={password,secret,lastCode:states[role].lastCode,singleLogin:true};
}
const wait=m=>new Promise(r=>setTimeout(r,m));

async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1480,height:940}});await c.route('**/*',r=>[origin,auth].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
const stockHeaders=new WeakMap();
async function newPage(c){
  const p=await c.newPage();p.setDefaultTimeout(supervision.limit(18000));
  p.on('request',r=>{
    const u=new URL(r.url());if(u.origin!==origin||!/^\/users\/(?:me|[a-f0-9-]{32,36})(?:\/|$)/i.test(u.pathname))return;
    void r.allHeaders().then(h=>{
      const headers=Object.fromEntries(['authorization','x-emby-authorization','x-emby-token'].filter(k=>h[k]).map(k=>[k,h[k]]));
      if(Object.values(headers).some(v=>/\bToken\s*=\s*"?[^",\s]+/i.test(v))||headers['x-emby-token']) stockHeaders.set(p,headers);
    }).catch(()=>{});
  });
  return p;
}
async function approve(c,code,role,{warm=false,mark=()=>{}}={}){
  const excluded=role==='nonmember';
  if(excluded){a(warm||installed&&cast==='phone');mark('excluded-open');}
  const p=await newPage(c);let s256=false,issuerPosts=0,cb=0,start=0,blocked=false,reason,expectedState;
  let startResponse,denial;
  p.on('console',msg=>{if(msg.type()==='error'&&msg.text().includes('form-action'))blocked=true;});
  try{
    a.match(code,/^[0-9]{6}$/);const id=principal(role),state=warm?null:loginState(role);
    p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==auth)return;
      if(r.isNavigationRequest()&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth'){
        s256=q.get('client_id')==='jellyfin-quick-connect'&&q.get('redirect_uri')===origin+callback&&q.get('response_type')==='code'&&q.get('code_challenge_method')==='S256'&&/^[\w-]{43}$/.test(q.get('code_challenge')||'')&&!!q.get('nonce')&&!!q.get('state');
        expectedState=q.get('state');
      }
      if(u.pathname.includes('/login-actions/')&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))issuerPosts++;
    });
    p.on('response',r=>{const u=new URL(r.url());if(u.origin!==origin)return;
      if(u.pathname===callback&&u.searchParams.has('state')&&u.searchParams.has('code')){
        cb=r.status();
        if(excluded&&!warm&&r.request().isNavigationRequest()&&r.request().frame()===p.mainFrame()){
          denial=denial===undefined?u:null;
        }
      }
      if(u.pathname==='/p0/media/login'&&r.request().method()==='POST'){start=r.status();startResponse=r;}
    });
    await p.goto(origin+'/p0/media/login');await p.locator('#device-code').fill(code);
    const submit=p.getByRole('button',{name:'Continue to site sign-in'});
    if(excluded&&warm){
      // An empty 403 can end Chromium's navigation as a failed document.
      // Witness the exact return flight, not DOM readiness on an error page.
      mark('excluded-callback');
      const [response]=await Promise.all([
        p.waitForResponse(r=>{
          const url=new URL(r.url());
          if(!r.request().isNavigationRequest())return false;
          if(url.origin===auth)return ![302,303].includes(r.status()); // reject a fresh prompt
          return url.origin===origin&&url.pathname===callback;
        },{timeout:supervision.limit(24000)}),
        submit.click({noWaitAfter:true}),
      ]);
      const returned=new URL(response.url());
      a.equal(returned.origin,origin);a.equal(returned.pathname,callback);
      a(s256&&expectedState&&returned.searchParams.get('code'));
      a.equal(returned.searchParams.get('state'),expectedState);
      a.equal(start,302);a.equal(issuerPosts,0);a.equal(blocked,false);
      a.equal(response.status(),403);a.equal(cb,403);
      return {excludedCallback:cb};
    }
    await submit.click();
    for(let i=0;i<supervision.polls(320);i++){
      if(excluded&&denial!==undefined)break;
      const u=new URL(p.url());
      if(u.origin===auth){if(warm){if(await p.locator('#password').isVisible())throw Error('warm issuer prompted');}else if(grant)await returningStep(p,id.user,state);else await issuerStep(p,role,id,state,origin);}
      else if(u.origin===origin){if(cb===403||u.pathname==='/p0/media/confirm'||start>=400||blocked)break;}
      else throw Error('unexpected sign-in origin');
      await wait(250);
    }
    if(start===502){
      const raw=(await startResponse.text()).trim();
      let value=raw;try{value=JSON.parse(raw);}catch{}
      if(typeof value==='string'&&/^issuer-(discovery|endpoint|(?:http|configuration)-[A-Za-z]{1,40})$/.test(value))reason=value;
    }
    console.error('Media OIDC',role,JSON.stringify({s256,issuerPosts,callbackStatus:cb,warm,start,blocked,reason}));
    a(s256&&(warm?issuerPosts===0:issuerPosts>0));
    if(grant&&!warm)a(issuerPosts===1&&state.submitted&&state.otpSubmitted);
    if(excluded){
      a(denial&&expectedState&&denial.searchParams.get('code'));
      a.equal(denial.searchParams.get('state'),expectedState);a.equal(start,302);a.equal(blocked,false);
      a.equal(cb,403);return {excludedCallback:cb};
    }
    a.equal(cb,302);a.equal(new URL(p.url()).pathname,'/p0/media/confirm');
    await p.getByText('p0-media-'+roles[role],{exact:true}).waitFor();await p.getByRole('button',{name:'Authorize this device'}).click();
    await p.getByText('Device authorized. Return to the Jellyfin client that showed the code.',{exact:true}).waitFor();
    return {s256,issuerPosts,callbackStatus:cb};
  }finally{
    // The excluded client's context owns its denied tab until both native
    // refusals have been checked. Do not race a page close with the 403.
    if(!excluded)await p.close();
  }
}
async function quickConnect(p){
  await p.goto(origin+'/web/');
  const dialog=p.getByRole('button',{name:/quick connect/i}).filter({visible:true}).first();
  const response=p.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname.toLowerCase()==='/quickconnect/initiate',{timeout:supervision.limit(24000)});
  await dialog.click();
  const r=await response;a.equal(r.status(),200);
  // Accept only the challenge also shown by the stock client; never read its secret for handoff.
  const code=(await r.json()).Code;a.match(code,/^[0-9]{6}$/);await p.getByText(code,{exact:false}).filter({visible:true}).first().waitFor();return code;
}
function api(p){return async(method,url,data,statusOnly=false)=>{
  for(let i=0;i<supervision.polls(80)&&!stockHeaders.has(p);i++)await wait(100);
  const headers=stockHeaders.get(p);if(!headers)throw Error('no stock authentication observation');
  // Readback and fixture setup reuse only this page's own stock session.
  return p.evaluate(async ({method,url,data,statusOnly,headers})=>{
  if(data!==undefined)headers['Content-Type']='application/json';
  const r=await fetch(url,{method,headers,body:data===undefined?undefined:JSON.stringify(data),cache:'no-store',redirect:'error'});
  if(statusOnly)return r.status;
  if(!r.ok)return {failure:'app-status',status:r.status};
  return r.headers.get('content-type')?.includes('json')?r.json():null;
},{method,url,data,statusOnly,headers}).then(result=>{
  if(result?.failure){console.error('Media app operation',JSON.stringify({method,route:url.split('?')[0].replace(/\/[a-f0-9-]{32,36}(?=\/|$)/ig,'/<item>'),...result}));throw Error('media application operation failed');}
  return result;
});};}
async function identity(p,role){const u=await api(p)('GET','/Users/Me');a.equal(u.Name,'p0-media-'+roles[role]);a.equal(u.Policy.IsAdministrator,role==='owner');a.equal(u.Policy.IsDisabled,false);a.match(u.Id,/^[a-f0-9-]{32,36}$/);
  if(cast){const key={reader:'viewerNative',outsider:'visitorNative'}[role];a(key);
    const id=u.Id.replaceAll('-','');a.equal(id,subs[key].replaceAll('-',''));
    a.equal(u.Policy.EnableAllFolders,false);a.equal(u.Policy.EnabledFolders.length,role==='reader'?1:0);return id;}
  return u.Id;}
async function enter(c,role,opt){const p=await newPage(c);const code=await quickConnect(p);await approve(c,code,role,opt);await p.waitForFunction(()=>location.hash.includes('home'));return {p,id:await identity(p,role)};}
async function setup(b){
  if(cast){
    a.notEqual(subs.viewerNative,subs.visitorNative);
    // No library or ACL writes, owner session, or seeded playback outcome.
    return {reader:subs.viewerNative.replaceAll('-',''),outsider:subs.visitorNative.replaceAll('-','')};
  }
  const c=await context(b);try{
  const {p}=await enter(c,'owner');const call=api(p);
  a.deepEqual(await call('GET','/Library/VirtualFolders'),[]);
  await call('POST','/Library/VirtualFolders?name=Screening&collectionType=homevideos&refreshLibrary=true',{LibraryOptions:{PathInfos:[{Path:'/media/field-clips'}],EnableRealtimeMonitor:false,EnableInternetProviders:false,TypeOptions:[{Type:'Video',MetadataFetchers:[],ImageFetchers:[]}]}});
  const [folder]=await call('GET','/Library/VirtualFolders');a.equal(folder.Name,'Screening');a(folder.ItemId);
  const people=await call('GET','/Users'), members={};
  for(const r of ['reader','outsider']){
    const [person,...more]=people.filter(u=>u.Name==='p0-media-'+roles[r]);a.equal(more.length,0);a(person);
    const policy={...person.Policy,EnableAllFolders:false,EnabledFolders:r==='reader'?[folder.ItemId]:[]};
    a.equal(policy.IsAdministrator,false);a.equal(policy.EnableMediaPlayback,true);
    await call('POST','/Users/'+person.Id+'/Policy',policy);
    const back=await call('GET','/Users/'+person.Id);a.deepEqual(back.Policy.EnabledFolders,policy.EnabledFolders);
    members[r]=person.Id;
  }
  a.notEqual(members.reader,members.outsider);return members;
}finally{await c.close();}}
function observeItem(p){let id;p.on('response',r=>{const u=new URL(r.url());const m=u.pathname.match(/\/Items\/([a-f0-9-]{32,36})\/PlaybackInfo/i);if(u.origin===origin&&r.ok()&&m)id=m[1];});return ()=>{a(id);return id;};}
async function deny(b,people,id){const c=await context(b);try{const v=await enter(c,'outsider');a.equal(v.id,people.outsider);const code=await api(v.p)('GET','/Videos/'+id+'/stream?static=true',undefined,true);a.equal(code,404);if(installed)await signOut(v.p);return code;}finally{await c.close();}}
async function signOut(p){
  const click=p.getByRole('button',{name:/settings|user menu/i}).filter({visible:true}).first();
  await click.click();await p.getByText('Sign Out',{exact:true}).filter({visible:true}).first().click();
  const yes=p.getByRole('button',{name:/^(yes|sign out)$/i}).filter({visible:true}).last();if(await yes.isVisible())await yes.click();
  await p.getByRole('button',{name:/quick connect/i}).filter({visible:true}).first().waitFor();
}
async function controls(b,person){
  const c=await context(b);
  try{
    const sso=await accountPage(c,principal('reader'),loginState('reader'),false,{role:'reader',email:castEmail('viewer')});
    a.equal(sso.subject,subs.viewer);
    const warm=await enter(c,'reader',{warm:true});a.equal(warm.id,person);
    await logout(sso.page);await warm.p.reload();a.equal(await identity(warm.p,'reader'),person);
    await signOut(warm.p);
    const code=await quickConnect(warm.p);const check=await newPage(c);
    await check.goto(origin+'/p0/media/login');await check.locator('#device-code').fill(code);
    await check.getByRole('button',{name:'Continue to site sign-in'}).click();await check.locator('#username').waitFor();a.equal(new URL(check.url()).origin,auth);await check.close();
    return {warmNativeId:person,issuerAndAppSignouts:true};
  }finally{await c.close();}
}
async function excluded(b,mark){const c=await context(b);try{
  const warm=!(installed&&cast==='phone');
  if(warm){
    mark('excluded-account');const issuer=await accountPage(c,principal('nonmember'),loginState('nonmember'),!grant,{role:'nonmember',email:castEmail('excluded')});
    a.equal(issuer.subject,subs.excluded);
  }
  mark('excluded-device-challenge');const p=await newPage(c);const code=await quickConnect(p);
  const {excludedCallback}=await approve(c,code,'nonmember',{warm,mark});
  mark('excluded-native-denial');a.equal(await p.evaluate(async supervised=>{
    return (await fetch('/Users/Me',{cache:'no-store',redirect:'error',signal:supervised?undefined:AbortSignal.timeout(15000)})).status;
  },supervision.active),401);
  const native=await p.evaluate(async supervised=>{
    return (await fetch('/Users/AuthenticateByName',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',
      redirect:'error',signal:supervised?undefined:AbortSignal.timeout(15000)})).status;
  },supervision.active);a.equal(native,403);
  mark('excluded-close');return {excludedCallback,excludedNativeLogin:native};
}finally{await c.close();}}
async function catalog(p){
  const read=api(p),views=await read('GET','/UserViews');
  a.equal(views.TotalRecordCount,1);a.equal(views.Items.length,1);
  const [folder]=views.Items;a.equal(folder.Name,cast==='phone'?'Phone screening':'Web screening');
  const list=await read('GET','/Items?ParentId='+encodeURIComponent(folder.Id)+'&Recursive=true&IncludeItemTypes=Video&EnableUserData=true');
  a.equal(list.TotalRecordCount,1);a.equal(list.Items.length,1);
  const [film]=list.Items;a.equal(film.Name,'Field Clock');a.equal(film.Type,'Video');
  for(const id of [folder.Id,film.Id])a.match(id,/^[a-f0-9]{32}$/);
  const asset={folder:folder.Id,item:film.Id};
  if(grant)a.deepEqual(asset,grant.binding.asset);
  const position=film.UserData.PlaybackPositionTicks;
  a(Number.isSafeInteger(position)&&position>=0);a.equal(film.UserData.Played,false);
  return {asset,position};
}
async function reset(p,v){
  // Stop inside the unplayed prefix. Never mark an item watched or clear a library.
  await p.mouse.move(700,500);
  const slider=p.locator('input.osdPositionSlider:visible');await slider.waitFor();
  const r=await slider.boundingBox();a(r&&r.width>200&&r.height>0);
  await p.mouse.click(r.x+r.width*.012,r.y+r.height/2);
  await p.waitForFunction(()=>{const v=document.querySelector('video');return v&&v.currentTime>0&&v.currentTime<15&&v.readyState>=2;});
  const start=await sample(v);a(start.rgb[0]>190&&start.rgb[2]<50);
  await p.goBack();await v.waitFor({state:'hidden'});
  const end=supervision.until(performance.now(),15000);
  while((await catalog(p)).position!==0){a(performance.now()<end);await wait(300);}
  await signOut(p);
}
async function web(){let stage;const mark=step=>{stage=step;markClient('jellyfin',step);};mark('setup');const b=await launch(origin);try{
  const step=require('../../journey_core/progress.cjs').journey('jellyfin.play-resume');
  const people=await step('roster',()=>setup(b));mark('member-signin');const c=await context(b);const actor=await enter(c,'reader');a.equal(actor.id,people.reader);
  if(grant){mark('original-position');a.equal((await catalog(actor.p)).position,0);}
  mark('member-playback');const item=observeItem(actor.p);const stop=await step('play',async()=>seekAndStop(actor.p,await clip(actor.p)));const id=item();
  if(grant){
    mark('saved-position');a.equal(id.replaceAll('-',''),grant.binding.asset.item);
    const deadline=supervision.until(performance.now(),15000);
    while(Math.abs((await catalog(actor.p)).position/1e7-stop)>=9){a(performance.now()<deadline);await wait(300);}
    mark('member-signout');await signOut(actor.p);
  }
  await c.close();
  mark('resume-signin');const fresh=await context(b);const read=await step('return',()=>enter(fresh,'reader'));a.equal(read.id,people.reader);const exact=observeItem(read.p);
  mark('resume-playback');const v=await clip(read.p),s=await sample(v);browserResume(s,stop);a.equal(exact(),id);
  console.error('Media readback',JSON.stringify({item:id,stop,resume:s.t,decoded:s.rgb}));
  await require('../../journey_core/review.cjs')(read.p,origin,()=>read.p.mouse.move(640,430));
  if(grant){mark('reset-position');await reset(read.p,v);}
  await fresh.close();
  mark('visitor-denial');const refusal=await step('visitor-denial',()=>deny(b,people,id));
  mark('issuer-denial');const neg=await step('issuer-denial',()=>excluded(b,mark));step.finish();
  mark('warm-and-signouts');const ctl=await controls(b,people.reader);
  console.log(JSON.stringify({journey:'jellyfin-browser-resume',mode:'sso',item:id,stop,resume:s.t,decoded:s.rgb,visitor:refusal,...neg,...ctl}));
}catch(e){
  console.error('Jellyfin SSO failed:',stage,e.name,(e.stack||'').match(/(?:sso|player|browser|web)\.cjs:\d+/)?.[0]||'');
  const at=['setup','member-signin','member-playback','resume-signin','resume-playback','visitor-denial','issuer-denial','warm-and-signouts',
    'excluded-account','excluded-device-challenge','excluded-callback','excluded-native-denial','excluded-open','excluded-close'].indexOf(stage);
  process.exitCode=process.env.PW_FULL_FAILURE_STEP==='jellyfin'&&at>=0?40+at:1;
}finally{await b.close();}}
if(require.main===module)web().catch(e=>{console.error('Jellyfin SSO launch failed:',e.name);process.exitCode=1;});
module.exports={launch,origin,context,approve,enter,setup,observeItem,deny,catalog,states,signOut,excluded,web,paired,reset};

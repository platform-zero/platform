'use strict';
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {launch,credential,issuerStep}=require('../seafile/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {clip,sample,seekAndStop}=require('./player.cjs');
const origin='https://jellyfin.p0.home.arpa',auth='https://auth.p0.home.arpa',callback='/p0/media/callback';
const cast={'media-web':'web','media-phone':'phone'}[process.env.PW_CASE_ROSTER];
const roles={owner:'owner',reader:cast?cast+'-viewer':'viewer',outsider:cast?cast+'-visitor':'visitor',nonmember:'excluded'};
const castEmail=(role)=>'media'+(cast||'')+role+'@p0.home.arpa';
const states={owner:{},reader:{},outsider:{},nonmember:{}};
const subs=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'media-subjects'),'utf8'));
const wait=m=>new Promise(r=>setTimeout(r,m));

async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1480,height:940}});await c.route('**/*',r=>[origin,auth].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
const stockHeaders=new WeakMap();
async function newPage(c){
  const p=await c.newPage();p.setDefaultTimeout(18000);
  p.on('request',r=>{
    const u=new URL(r.url());if(u.origin!==origin||!/^\/users\/(?:me|[a-f0-9-]{32,36})(?:\/|$)/i.test(u.pathname))return;
    void r.allHeaders().then(h=>{
      const headers=Object.fromEntries(['authorization','x-emby-authorization','x-emby-token'].filter(k=>h[k]).map(k=>[k,h[k]]));
      if(Object.values(headers).some(v=>/\bToken\s*=\s*"?[^",\s]+/i.test(v))||headers['x-emby-token']) stockHeaders.set(p,headers);
    }).catch(()=>{});
  });
  return p;
}
async function approve(c,code,role,{warm=false}={}){
  const p=await newPage(c);let s256=false,issuerPosts=0,cb=0,start=0,blocked=false,reason;
  let startResponse;
  p.on('console',msg=>{if(msg.type()==='error'&&msg.text().includes('form-action'))blocked=true;});
  try{
    a.match(code,/^[0-9]{6}$/);const id=credential(role,'issuer');
    p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==auth)return;
      if(r.isNavigationRequest()&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth')s256||=
        q.get('client_id')==='jellyfin-quick-connect'&&q.get('redirect_uri')===origin+callback&&q.get('response_type')==='code'&&q.get('code_challenge_method')==='S256'&&/^[\w-]{43}$/.test(q.get('code_challenge')||'')&&!!q.get('nonce')&&!!q.get('state');
      if(u.pathname.includes('/login-actions/')&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))issuerPosts++;
    });
    p.on('response',r=>{const u=new URL(r.url());if(u.origin!==origin)return;
      if(u.pathname===callback&&u.searchParams.has('state')&&u.searchParams.has('code'))cb=r.status();
      if(u.pathname==='/p0/media/login'&&r.request().method()==='POST'){start=r.status();startResponse=r;}
    });
    await p.goto(origin+'/p0/media/login');await p.locator('#device-code').fill(code);await p.getByRole('button',{name:'Continue to site sign-in'}).click();
    for(let i=0;i<320;i++){
      const u=new URL(p.url());
      if(u.origin===auth){if(warm){if(await p.locator('#password').isVisible())throw Error('warm issuer prompted');}else await issuerStep(p,role,id,states[role],origin);}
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
    if(role==='nonmember'){a.equal(cb,403);return {excludedCallback:cb};}
    a.equal(cb,302);a.equal(new URL(p.url()).pathname,'/p0/media/confirm');
    await p.getByText('p0-media-'+roles[role],{exact:true}).waitFor();await p.getByRole('button',{name:'Authorize this device'}).click();
    await p.getByText('Device authorized. Return to the Jellyfin client that showed the code.',{exact:true}).waitFor();
    return {s256,issuerPosts,callbackStatus:cb};
  }finally{await p.close();}
}
async function quickConnect(p){
  await p.goto(origin+'/web/');
  const dialog=p.getByRole('button',{name:/quick connect/i}).filter({visible:true}).first();
  const response=p.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname.toLowerCase()==='/quickconnect/initiate',{timeout:24000});
  await dialog.click();
  const r=await response;a.equal(r.status(),200);
  // Accept only the challenge also shown by the stock client; never read its secret for handoff.
  const code=(await r.json()).Code;a.match(code,/^[0-9]{6}$/);await p.getByText(code,{exact:false}).filter({visible:true}).first().waitFor();return code;
}
function api(p){return async(method,url,data,statusOnly=false)=>{
  for(let i=0;i<80&&!stockHeaders.has(p);i++)await wait(100);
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
async function deny(b,people,id){const c=await context(b);try{const v=await enter(c,'outsider');a.equal(v.id,people.outsider);const code=await api(v.p)('GET','/Videos/'+id+'/stream?static=true',undefined,true);a.equal(code,404);return code;}finally{await c.close();}}
async function signOut(p){
  const click=p.getByRole('button',{name:/settings|user menu/i}).filter({visible:true}).first();
  await click.click();await p.getByText('Sign Out',{exact:true}).filter({visible:true}).first().click();
  const yes=p.getByRole('button',{name:/^(yes|sign out)$/i}).filter({visible:true}).last();if(await yes.isVisible())await yes.click();
  await p.getByRole('button',{name:/quick connect/i}).filter({visible:true}).first().waitFor();
}
async function controls(b,person){
  const c=await context(b);
  try{
    const sso=await accountPage(c,credential('reader','issuer'),states.reader,false,{role:'reader',email:castEmail('viewer')});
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
async function excluded(b){const c=await context(b);try{
  const issuer=await accountPage(c,credential('nonmember','issuer'),states.nonmember,true,{role:'nonmember',email:castEmail('excluded')});
  a.equal(issuer.subject,subs.excluded);const p=await newPage(c);const code=await quickConnect(p);
  const {excludedCallback}=await approve(c,code,'nonmember',{warm:true});
  a.equal(await p.evaluate(async()=>{const r=await fetch('/Users/Me');return r.status;}),401);
  const native=await p.evaluate(async()=>{const r=await fetch('/Users/AuthenticateByName',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});return r.status;});a.equal(native,403);
  return {excludedCallback,excludedNativeLogin:native};
}finally{await c.close();}}
async function web(){const b=await launch(origin);let stage='setup';try{
  const people=await setup(b);stage='member playback';const c=await context(b);const actor=await enter(c,'reader');a.equal(actor.id,people.reader);
  const item=observeItem(actor.p);const stop=await seekAndStop(actor.p,await clip(actor.p));const id=item();await c.close();
  stage='independent resume';const fresh=await context(b);const read=await enter(fresh,'reader');a.equal(read.id,people.reader);const exact=observeItem(read.p);
  const v=await clip(read.p),s=await sample(v);a(Math.abs(s.t-stop)<9&&s.rgb[2]>190&&s.frames>0);a.equal(exact(),id);
  console.error('Media readback',JSON.stringify({item:id,stop,resume:s.t,decoded:s.rgb}));
  await fresh.close();
  stage='visitor and issuer controls';const refusal=await deny(b,people,id),neg=await excluded(b);
  stage='warm return and sign-outs';const ctl=await controls(b,people.reader);
  console.log(JSON.stringify({journey:'jellyfin-browser-resume',mode:'sso',item:id,stop,resume:s.t,decoded:s.rgb,visitor:refusal,...neg,...ctl}));
}catch(e){console.error('Jellyfin SSO failed:',stage,e.name,(e.stack||'').match(/(?:sso|player|browser|web)\.cjs:\d+/)?.[0]||'');process.exitCode=1;}finally{await b.close();}}
if(require.main===module)web().catch(e=>{console.error('Jellyfin SSO launch failed:',e.name);process.exitCode=1;});
module.exports={launch,origin,context,approve,enter,setup,observeItem,deny};

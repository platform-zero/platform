'use strict';
const supervision=require('../../journey_core/progress.cjs');

// All mutations are normal Element UI actions. Observe the client's own HTTPS responses for room/event identity.
const {launch,chat,credential,issuerStep,returningStep,host,origin:route,issuer}=require('../../journey_core/browser.cjs');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const hs=host('matrix'), mas=route('matrix-auth');
const rosters=require('./case-actors.json'),profile=process.env.PW_CASE_ROSTER??'original';
assert(Object.hasOwn(rosters,profile),'unknown commissioned Matrix roster');const users=rosters[profile];
const mxid=r=>'@'+users[r]+':'+hs;
const fresh=prefix=>prefix+' '+randomBytes(10).toString('hex');
const btn=(p,name)=>p.getByRole('button',{name,exact:true});
const shown=async loc=>loc.first().isVisible();
const pause=ms=>new Promise(r=>setTimeout(r,ms));
const note=phase=>console.log('Element: '+phase);
function statePath(role){assert.ok(Object.hasOwn(users,role));return path.join(process.env.PW_SITE,role+'-enrolled.json')}
// A submitted MAS form may still be visible. The original main-frame POST,
// not a second click or a retiring document, is the submission witness.
async function grantPost(p,href,click,{timeout=3000,deadline=Infinity,mark=()=>{}}={}){
  const page=new URL(href),frame=p.mainFrame();
  assert(page.origin===mas&&/^\/consent\/[^/]+$/.test(page.pathname)&&p.url()===href,'unexpected MAS grant');
  const stop=Math.min(supervision.until(performance.now(),timeout),deadline);
  assert(performance.now()<stop,'expired MAS consent window');
  let settle;
  const submission=new Promise(resolve=>{settle=resolve;});
  function observe(r){
    if(!r.isNavigationRequest()||r.frame()!==frame)return;
    settle(performance.now()<stop&&r.method()==='POST'&&r.url()===href);
  }
  p.on('request',observe);
  const timer=Number.isFinite(stop)?setTimeout(()=>settle(false),stop-performance.now()):undefined;
  try{
    try{await click();}
    catch(err){
      if(!/Execution context was destroyed|Target page, context or browser has been closed|Frame was detached/.test(err.message)){
        if(/stale MAS control|unexpected MAS consent form/.test(err.message))mark('tab-consent-form');
        throw err;
      }
    }
    mark('tab-consent-post');
    assert(await submission&&performance.now()<deadline,'missing original MAS consent submission');
  }finally{clearTimeout(timer);p.off('request',observe);}
}
async function approve(p,href,end){
  const button=await btn(p,'Allow').elementHandle();
  try{
    assert(await button.evaluate((el,url)=>location.href===url&&el.isConnected&&!el.disabled&&el.getClientRects().length>0&&
      el.form?.method==='post'&&el.form.action===url,href),'unexpected MAS consent form');
    await grantPost(p,href,()=>button.click({timeout:Number.isFinite(end)?Math.max(1,end-performance.now()):0}),{deadline:end});
  }finally{await button.dispose();}
}
function phoneGrant(){
  const key=process.env.PW_CA_RETURN_PHONE||process.env.PW_CA_RETURN_CALL;
  if(!key)return null;
  const [actorSet,operation]={'element.phone-reply':['chat-phone','phone-reply-once'],
    'livekit.phone-call':['call-phone','phone-call-once'],'livekit.peer-call':['call-web','peer-call-once']}[key];
  assert.equal(profile,actorSet);assert.equal(Boolean(process.env.PW_CA_RETURN_CALL),profile==='call-web');
  assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
  const g=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'grant.json'),'utf8'));
  assert.equal(g.binding.journey,key);assert.equal(g.operation,operation);
  assert.deepEqual(Object.keys(users).map(role=>g[role].subject),g.binding.subjects);
  for(const [role,user] of Object.entries(users))assert.equal(g[role].user,user);
  return g;
}
// Run inside the Element page. Return only fixed UI predicates, never DOM
// text, identity, room names, URLs, session data or arbitrary fingerprints.
function homeFlags({expected,origin}){
  if(location.origin!==origin)return null;
  const client=window.mxMatrixClientPeg?.get?.();
  const visible=el=>el.getClientRects().length>0&&getComputedStyle(el).visibility==='visible';
  const controls=[...document.querySelectorAll('button,[role="button"],a')].filter(visible);
  const match=name=>controls.some(el=>el.getAttribute('aria-label')===name||el.textContent.trim()===name);
  const flags=[!!client,!!client&&client.getUserId()===expected,client?.getSyncState?.()==='SYNCING',
    [...document.querySelectorAll('[role="dialog"],dialog')].some(visible),
    ...['Sign in','Continue','Dismiss','Not now','Ok','New room','Verify this session','Use recovery key','Done','Set up recovery','Skip','Try again'].map(match)];
  return flags.reduce((bits,on,i)=>bits|(Number(on)<<i),0);
}
async function login(browser,role,{context=null,observe=null,warm=false,direct=false,recoveryKey=null,progress=()=>{},grant=phoneGrant(),commission=false,warmActor=null,accountOnly=false}={}){
  context ??= await browser.newContext();const p=await context.newPage();p.setDefaultTimeout(supervision.limit(15000));
  if(observe)observe(p);
  let lastHome=null;
  async function observeHome(blocked){
    if(!supervision.active)return;
    const flags=await p.evaluate(homeFlags,{expected:mxid(role),origin:chat}).catch(()=>null);
    const state=flags===null?3:blocked?2:1;
    const signature=(flags??0)*3+state;
    if(lastHome!==signature){supervision.event(26,state,flags??0);lastHome=signature;}
  }
  if(grant||commission)assert(!direct&&!(grant&&commission)&&!warm);
  const state=statePath(role), enrolled=grant?{...grant[role],singleLogin:true}:fs.existsSync(state)?JSON.parse(fs.readFileSync(state)):{};
  if(warmActor)assert(warm&&!grant&&!commission&&!direct);
  const id=grant?grant[role]:warmActor||credential(role,direct?'native':'issuer');assert.equal(id.user,users[role]);let nativeSubmitted=false,submittedGrant=null;
  if(direct)await context.route('**/*',r=>[chat,mas,'https://'+hs,...(process.env.PW_LIVEKIT_MODE==='direct'?[route('matrix-rtc')]:[])].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  // Commission through MAS itself, without authorizing an Element device.
  if(accountOnly)assert(grant&&role==='member-b'&&['chat-phone','call-phone'].includes(profile));
  await p.goto(commission||accountOnly?mas+'/account/':chat);const end=supervision.until(performance.now(),120000);while(performance.now()<end){
    const href=p.url(),origin=new URL(href).origin;
    if(origin===issuer){
      progress('issuer');
      assert(!direct,'unexpected external issuer on native stack');
      if(warm){if(await shown(p.locator('#username,#password,input[name=otp]')))throw Error('warm issuer requested credentials again');}
      else {
        if(grant)await returningStep(p,id.user,enrolled);
        else await issuerStep(p,role,id,enrolled,chat);
        fs.writeFileSync(state,JSON.stringify(enrolled),{mode:0o600});
      }
    }
    else if(origin===mas){
      progress('mas');
      if((commission||accountOnly)&&new URL(href).pathname==='/account/'&&await shown(btn(p,'Sign out of account'))){
        assert(enrolled.password&&enrolled.secret&&enrolled.lastCode);
        if(accountOnly)assert(enrolled.submitted&&enrolled.otpSubmitted);return p;
      }
      if((commission||accountOnly)&&await shown(btn(p,'Sign in'))){
        assert(!submittedGrant);submittedGrant=href;await btn(p,'Sign in').click();
      }
      if(href===submittedGrant){await pause(200);continue;}
      if(direct&&await shown(p.locator('input[name=password]'))){
        assert(!nativeSubmitted);await p.locator('input[name=username]').fill(id.user);await p.locator('input[name=password]').fill(id.password);
        await p.locator('form:has(input[name=password]) button[type=submit]').click(); nativeSubmitted=true;
      }else if(await shown(btn(p,'Allow'))){
        progress('consent');
        assert(!submittedGrant,'unexpected second MAS grant');
        if(p.url()!==href){
          assert(!/^\/consent\//.test(new URL(href).pathname)&&new URL(p.url()).origin===mas,'unexpected MAS navigation');
          await pause(200);continue;
        }
        assert(!commission&&!accountOnly,'unexpected device consent');
        await approve(p,href,end);submittedGrant=href;
      }else if(await shown(btn(p,'Skip')))await btn(p,'Skip').click();
      else if(await shown(btn(p,'Continue')))await btn(p,'Continue').click();
    }else if(origin===chat){
      progress('home');assert(!commission&&!accountOnly,'unexpected Element navigation');
      // Independent onboarding tips can cover one another or disappear between
      // isVisible and click. Never force through a modal; re-read the current UI.
      const tips=await shown(p.getByText('Introducing Sections',{exact:true}))?['Ok','Not now','Dismiss']:['Not now','Dismiss'];
      let blocked=false,dismissed=false;
      for(const name of tips){
        const controls=await btn(p,name).elementHandles();
        try{
          const ready=[];
          for(const control of controls){
            if(!await control.isVisible())continue;
            blocked=true;
            if(await control.isEnabled()&&await control.evaluate(el=>{
              const r=el.getBoundingClientRect();
              return el.isConnected&&el.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));
            }))ready.push(control);
          }
          assert(ready.length<=1,'ambiguous onboarding controls');
          if(ready.length){
            assert.equal(new URL(p.url()).origin,chat);
            const control=ready[0];
            await control.click();
            await control.waitForElementState('hidden');
            dismissed=true;break;
          }
        }finally{await Promise.all(controls.map(c=>c.dispose()));}
      }
      if(dismissed)continue;
      if(blocked){await observeHome(true);await pause(150);continue;}
      if(warm&&recoveryKey&&await shown(btn(p,'Use recovery key'))){
        await require('./device-key.cjs').verify(p,recoveryKey);recoveryKey=null;
      }else if(warm&&await shown(btn(p,'Done')))await btn(p,'Done').click();
      else if(await shown(btn(p,'New room'))){
        assert(!commission,'device created before manual consent');
        if(grant)assert(enrolled.submitted&&enrolled.otpSubmitted);
        if(direct){assert(nativeSubmitted);assert.equal(await p.evaluate(async()=> (await window.mxMatrixClientPeg.get().whoami()).user_id),mxid(role));}
        return p;
      }
      else if(await shown(p.getByRole('link',{name:'Sign in',exact:true})))await p.getByRole('link',{name:'Sign in',exact:true}).click();
      else if(await shown(btn(p,'Continue')))await btn(p,'Continue').click();
      else await observeHome(false);
    }
    await pause(200);
  }
  const here=new URL(p.url()).origin;
  const origin=here===chat?'chat':here===mas?'mas':here===issuer?'issuer':'other';
  const controls=[];
  for(const name of ['Sign in','Continue','Allow','Skip','Dismiss','Not now','Ok','New room','Verify this session','Use recovery key','Done','Set up recovery']){
    if(await shown(p.getByRole('button',{name,exact:true}).or(p.getByRole('link',{name,exact:true}))))controls.push(name);
  }
  const cues=[];
  for(const name of ['Introducing Sections','Verify this session','Set up recovery','Check your email','Something went wrong','Unable to connect','You are signed in','Signing in']){
    if(await shown(p.getByText(name,{exact:true})))cues.push(name);
  }
  const accountReady=origin==='chat'&&await p.evaluate(expected=>window.mxMatrixClientPeg?.get()?.getUserId()===expected,mxid(role));
  console.error('Element Home observation',JSON.stringify({origin,controls,cues,accountReady}));
  throw Error('account did not reach Element Home');
}
function matrixResponse(r,method){const u=new URL(r.url());return u.origin==='https://'+hs && u.pathname.startsWith('/_matrix/client/') && r.request().method()===method}
async function create(p,name){
  note('open private room dialog');await btn(p,'New room').click();await p.getByRole('heading',{name:'Create a private room'}).waitFor();
  await p.getByPlaceholder('Name',{exact:true}).fill(name);
  note('submit private room');
  const [r]=await Promise.all([p.waitForResponse(r=>matrixResponse(r,'POST')&&new URL(r.url()).pathname.endsWith('/createRoom'),{timeout:supervision.limit(45000)}),btn(p,'Create room').click()]);
  assert.equal(r.status(),200);const body=r.request().postDataJSON();assert.ok(['private_chat','trusted_private_chat'].includes(body.preset)||body.visibility==='private');
  assert.ok(body.initial_state.some(s=>s.type==='m.room.encryption'&&s.content.algorithm==='m.megolm.v1.aes-sha2'));
  const {room_id:room}=await r.json();assert.match(room,/^![^/\s]+$/);return room;
}
async function invite(p,room,role){
  note('invite');const target=mxid(role);
  let invite=p.getByRole('button',{name:/^Invite( to this room| people)?$/i}).first();
  if(!await invite.isVisible()){const people=p.getByRole('button',{name:/room info|room details|room members|show members/i}).first();await people.click();}
  await invite.click();const field=p.getByRole('dialog').locator('input:visible').first();await field.fill(target);
  await p.getByText(target,{exact:true}).last().click();
  const [res]=await Promise.all([p.waitForResponse(r=>matrixResponse(r,'POST') && decodeURIComponent(new URL(r.url()).pathname).endsWith('/'+room+'/invite')),(async()=>{
    await btn(p,'Invite').last().click();
    // A first contact has a second, explicit consent dialog, before any invite is sent.
    await p.getByRole('heading',{name:'Invite new contacts to this chat?',exact:true}).waitFor();
    await btn(p,'Invite').last().click();
  })()]);
  assert.equal(res.status(),200);assert.equal(res.request().postDataJSON().user_id,target);
}
async function accept(p,name,room){
  note('accept invite');await p.goto(chat+'/#/room/'+encodeURIComponent(room));
  await p.getByRole('heading',{name:'Do you want to join '+name+'?',exact:true}).waitFor();
  await btn(p,'Accept').click();await p.locator('[contenteditable=true]:visible').last().waitFor();
}
async function send(p,room,text){
  const input=p.locator('[contenteditable=true]:visible').last();await input.fill(text);
  const [r]=await Promise.all([p.waitForResponse(r=>matrixResponse(r,'PUT') && decodeURIComponent(new URL(r.url()).pathname).includes('/rooms/'+room+'/send/m.room.encrypted/'),{timeout:supervision.limit(45000)}),input.press('Enter')]);
  assert.equal(r.status(),200);const b=r.request().postDataJSON();assert.equal(b.algorithm,'m.megolm.v1.aes-sha2');assert.ok(typeof b.ciphertext==='string'&&b.ciphertext.length>0);assert.ok(!JSON.stringify(b).includes(text));
  const {event_id:id}=await r.json();assert.match(id,/^\$[\w+/=-]+$/);return id;
}
async function received(p,text,id){const tile=p.locator(`[data-event-id="${id}"]`);await tile.getByText(text,{exact:true}).first().waitFor({timeout:supervision.limit(45000)});}
async function denied(p,room,secrets){
  note('nonmember follows room link');await p.goto(chat+'/#/room/'+encodeURIComponent(room));
  const join=p.getByRole('button',{name:/^Join( room| the (room|discussion))?$/i}).first();
  const [r]=await Promise.all([p.waitForResponse(r=>{
    if(!matrixResponse(r,'POST'))return false;
    const route=decodeURIComponent(new URL(r.url()).pathname).replace(/^\/_matrix\/client\/(?:v3|r0)\//,'');
    return route==='join/'+room||route==='rooms/'+room+'/join';
  },{timeout:supervision.limit(25000)}),join.click()]);
  assert.equal(r.status(),403);assert.equal((await r.json()).errcode,'M_FORBIDDEN');for(const text of secrets)assert.equal(await p.getByText(text,{exact:true}).count(),0);return r.status();
}
module.exports={launch,chat,hs,users,statePath,homeFlags,login,grantPost,create,invite,accept,send,received,denied,mxid,fresh,note};

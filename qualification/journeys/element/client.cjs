'use strict';
// All mutations are normal Element UI actions. Observe the client's own HTTPS responses for room/event identity.
const {launch,chat,credential,issuerStep,host,origin:route,issuer}=require('../../journey_core/browser.cjs');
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
async function login(browser,role,{context=null,observe=null,warm=false,direct=false,recoveryKey=null}={}){
  context ??= await browser.newContext();const p=await context.newPage();p.setDefaultTimeout(15000);
  if(observe)observe(p);
  const state=statePath(role), enrolled=fs.existsSync(state)?JSON.parse(fs.readFileSync(state)):{};
  const id=credential(role,direct?'native':'issuer');assert.equal(id.user,users[role]);let nativeSubmitted=false,consentSubmitted=false;
  if(direct)await context.route('**/*',r=>[chat,mas,'https://'+hs,...(process.env.PW_LIVEKIT_MODE==='direct'?[route('matrix-rtc')]:[])].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  await p.goto(chat);const end=Date.now()+120000;while(Date.now()<end){
    const origin=new URL(p.url()).origin;
    if(origin===issuer){
      assert(!direct,'unexpected external issuer on native stack');
      if(warm){if(await shown(p.locator('#username,#password,input[name=otp]')))throw Error('warm issuer requested credentials again');}
      else {await issuerStep(p,role,id,enrolled,chat);fs.writeFileSync(state,JSON.stringify(enrolled),{mode:0o600});}
    }
    else if(origin===mas){
      if(direct&&await shown(p.locator('input[name=password]'))){
        assert(!nativeSubmitted);await p.locator('input[name=username]').fill(id.user);await p.locator('input[name=password]').fill(id.password);
        await p.locator('form:has(input[name=password]) button[type=submit]').click(); nativeSubmitted=true;
      }else if(await shown(btn(p,'Allow'))){
        assert(!consentSubmitted,'MAS consent already submitted');consentSubmitted=true;
        await btn(p,'Allow').click();
      }else if(await shown(btn(p,'Skip')))await btn(p,'Skip').click();
      else if(await shown(btn(p,'Continue')))await btn(p,'Continue').click();
    }else if(origin===chat){
      // Independent onboarding tips can cover one another or disappear between
      // isVisible and click. Never force through a modal; re-read the current UI.
      let dismissed=false;
      const tips=await shown(p.getByText('Introducing Sections',{exact:true}))?['Ok','Not now','Dismiss']:['Not now','Dismiss'];
      for(const name of tips){const tip=btn(p,name).first();if(await tip.isVisible()){
        try{await tip.click({timeout:800});dismissed=true;break;}catch(e){if(e.name!=='TimeoutError')throw e;}
      }}
      if(dismissed){await pause(150);continue;}
      if(warm&&recoveryKey&&await shown(btn(p,'Use recovery key'))){
        await require('./device-key.cjs').verify(p,recoveryKey);recoveryKey=null;
      }else if(warm&&await shown(btn(p,'Done')))await btn(p,'Done').click();
      else if(await shown(btn(p,'New room'))){
        if(direct){assert(nativeSubmitted);assert.equal(await p.evaluate(async()=> (await window.mxMatrixClientPeg.get().whoami()).user_id),mxid(role));}
        return p;
      }
      else if(await shown(p.getByRole('link',{name:'Sign in',exact:true})))await p.getByRole('link',{name:'Sign in',exact:true}).click();
      else if(await shown(btn(p,'Continue')))await btn(p,'Continue').click();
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
  const [r]=await Promise.all([p.waitForResponse(r=>matrixResponse(r,'POST')&&new URL(r.url()).pathname.endsWith('/createRoom'),{timeout:45000}),btn(p,'Create room').click()]);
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
  const [r]=await Promise.all([p.waitForResponse(r=>matrixResponse(r,'PUT') && decodeURIComponent(new URL(r.url()).pathname).includes('/rooms/'+room+'/send/m.room.encrypted/'),{timeout:45000}),input.press('Enter')]);
  assert.equal(r.status(),200);const b=r.request().postDataJSON();assert.equal(b.algorithm,'m.megolm.v1.aes-sha2');assert.ok(typeof b.ciphertext==='string'&&b.ciphertext.length>0);assert.ok(!JSON.stringify(b).includes(text));
  const {event_id:id}=await r.json();assert.match(id,/^\$[\w+/=-]+$/);return id;
}
async function received(p,text,id){const tile=p.locator(`[data-event-id="${id}"]`);await tile.getByText(text,{exact:true}).first().waitFor({timeout:45000});}
async function denied(p,room,secrets){
  note('nonmember follows room link');await p.goto(chat+'/#/room/'+encodeURIComponent(room));
  const join=p.getByRole('button',{name:/^Join( room| the (room|discussion))?$/i}).first();
  const [r]=await Promise.all([p.waitForResponse(r=>matrixResponse(r,'POST') && decodeURIComponent(new URL(r.url()).pathname).includes(room) && new URL(r.url()).pathname.includes('/join'),{timeout:25000}),join.click()]);
  assert.equal(r.status(),403);assert.equal((await r.json()).errcode,'M_FORBIDDEN');for(const text of secrets)assert.equal(await p.getByText(text,{exact:true}).count(),0);return r.status();
}
module.exports={launch,chat,hs,users,statePath,login,create,invite,accept,send,received,denied,mxid,fresh,note};

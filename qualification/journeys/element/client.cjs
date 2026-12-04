'use strict';
// All mutations are normal Element UI actions. Observe the client's own HTTPS responses for room/event identity.
const {launch,chat,credential,issuerStep}=require('../seafile/browser.cjs');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const hs='matrix.p0.home.arpa', mas='https://matrix-auth.p0.home.arpa', issuer='https://auth.p0.home.arpa';
const users={'member-a':'chatalice','member-b':'chatbob',nonmember:'chatvisitor'};
const mxid=r=>'@'+users[r]+':'+hs;
const fresh=prefix=>prefix+' '+randomBytes(10).toString('hex');
const btn=(p,name)=>p.getByRole('button',{name,exact:true});
const shown=async loc=>loc.first().isVisible();
const pause=ms=>new Promise(r=>setTimeout(r,ms));
const note=phase=>console.log('Element: '+phase);
function statePath(role){assert.ok(Object.hasOwn(users,role));return path.join(process.env.PW_SITE,role+'-enrolled.json')}
async function login(browser,role){
  const context=await browser.newContext();const p=await context.newPage();p.setDefaultTimeout(15000);
  const state=statePath(role), enrolled=fs.existsSync(state)?JSON.parse(fs.readFileSync(state)):{};
  const id=credential(role,'issuer');assert.equal(id.user,users[role]);
  await p.goto(chat);const end=Date.now()+120000;while(Date.now()<end){
    const origin=new URL(p.url()).origin;
    if(origin===issuer){await issuerStep(p,role,id,enrolled,chat);fs.writeFileSync(state,JSON.stringify(enrolled),{mode:0o600});}
    else if(origin===mas){
      if(await shown(btn(p,'Skip')))await btn(p,'Skip').click();
      else if(await shown(btn(p,'Continue')))await btn(p,'Continue').click();
    }else if(origin===chat){
      if(await shown(btn(p,'Not now')))await btn(p,'Not now').click();
      else if(await shown(btn(p,'Dismiss')))await btn(p,'Dismiss').click();
      else if(await shown(btn(p,'New room')))return p;
      else if(await shown(p.getByRole('link',{name:'Sign in',exact:true})))await p.getByRole('link',{name:'Sign in',exact:true}).click();
      else if(await shown(btn(p,'Continue')))await btn(p,'Continue').click();
    }
    await pause(200);
  }throw Error('account did not reach Element Home');
}
function matrixResponse(r,method){const u=new URL(r.url());return u.origin==='https://'+hs && u.pathname.startsWith('/_matrix/client/') && r.request().method()===method}
async function create(p,name){
  note('create private room');await btn(p,'New room').click();await p.getByRole('heading',{name:'Create a private room'}).waitFor();
  await p.getByPlaceholder('Name',{exact:true}).fill(name);
  const [r]=await Promise.all([p.waitForResponse(r=>matrixResponse(r,'POST')&&new URL(r.url()).pathname.endsWith('/createRoom')),btn(p,'Create room').click()]);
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
module.exports={launch,chat,hs,login,create,invite,accept,send,received,denied,mxid,fresh,note};

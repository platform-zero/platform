'use strict';
const C=require('./guest_element_contract.cjs');
const {need,chat,title,text}=C;
const button=(p,name)=>p.getByRole('button',{name,exact:true});
const dialog=p=>p.getByRole('dialog');
const roomURL=(room,event)=>{need(C.roomId(room) && (!event || C.eventId(event)));return chat+'/#/room/'+encodeURIComponent(room)+(event?'/'+encodeURIComponent(event):'');};
// SDK reads may await sync/backup I/O; locator timeouts do not bound evaluate().
// On expiry unwind through fresh() and close the context. No retry, especially not of a write.
async function observe(page,fn,arg) {
  let timer;try{return await Promise.race([page.evaluate(fn,arg),new Promise((_,reject)=>{
    timer=setTimeout(()=>reject(Error('element-read-timeout')),15000);
  })]);}finally{clearTimeout(timer);}
}
async function actor(page,mxid) {
  need(new URL(page.url()).origin===chat);
  await page.waitForFunction(id=>location.origin==='https://chat.p0.home.arpa' && window.mxMatrixClientPeg?.get()?.getUserId()===id,mxid);
}
// Keep the origin/account check in the same DOM task as the sensitive field write;
// a navigation between Playwright calls must never receive an original key.
async function fillKey(field,mxid,key) {
  await field.evaluate((el,{mxid,key})=>{
    if (el.ownerDocument!==document || location.origin!=='https://chat.p0.home.arpa' ||
        window.mxMatrixClientPeg?.get()?.getUserId()!==mxid || !el.closest('[role=dialog]') ||
        !(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) ||
        el.disabled || el.readOnly || !el.getClientRects().length) throw Error('key-field-refused');
    const proto=el instanceof HTMLInputElement?HTMLInputElement.prototype:HTMLTextAreaElement.prototype;
    Object.getOwnPropertyDescriptor(proto,'value').set.call(el,key);el.dispatchEvent(new Event('input',{bubbles:true}));
  },{mxid,key});
}
async function keys(page,role,mxid,binding,journal,original,custody,keyGate) {
  await actor(page,mxid);
  // No reset, fallback key, "Not now", clipboard, downloaded file or retry. A
  // real first-use wizard requiring an unrecognised second confirmation stops here.
  if(journal){
    need(!original);const create=button(page,'Create recovery key');await create.waitFor();
    need(await observe(page,async id=>{const c=window.mxMatrixClientPeg.get();if(c.getUserId()!==id)return false;
      const keys=await c.http.authedRequest('POST','/keys/query',undefined,{device_keys:{[id]:[]}});
      return !Object.keys(keys.failures??{}).length && ['master_keys','self_signing_keys','user_signing_keys'].every(k=>!keys[k]?.[id]) &&
      (await c.secretStorage.getDefaultKeyId())===null && (await c.getCrypto().getKeyBackupInfo())===null;},mxid));
    journal.spend('key-'+role);keyGate.begin();await create.click();
    const d=dialog(page), display=d.getByText(/^[1-9A-HJ-NP-Za-km-z\s]{48,80}$/);await display.waitFor();
    const key=(await display.innerText()).trim(), keyHash=C.keyPin(key);
    await button(d,'Continue').click();await fillKey(d.locator('input:visible,textarea:visible'),mxid,key);
    await button(d,'Finish set up').click();await button(d,'Close dialog').click();
    keyGate.end();await custody.sealNew(role,binding,key);return keyHash;
  }
  need(C.digest(original?.keyHash) && C.digest(original.backupPin));
  const noSetup=async()=>need(await page.getByRole('button',{name:/^(Create recovery key|Finish set up|Reset identity)$/}).count()===0);
  const use=button(page,'Use recovery key');await use.waitFor();await noSetup();await use.click();
  const d=dialog(page), field=d.locator('[title="Recovery key"]');await field.waitFor();await noSetup();await actor(page,mxid);
  const backup=await observe(page,async id=>{const c=window.mxMatrixClientPeg.get();if(c.getUserId()!==id)return null;
    const info=await c.getCrypto().getKeyBackupInfo();return [info.version,info.auth_data.public_key];},mxid);
  need(C.pin(backup)===original.backupPin);
  const key=await custody.openOriginal(role,binding);need(C.keyPin(key)===original.keyHash);
  await fillKey(field,mxid,key);await noSetup();await button(d,'Continue').click();await noSetup();await button(d,'Done').click();
  return original.keyHash;
}
async function device(page,mxid,original) {
  // Read only PUBLIC identity and backup information from the signed-in client.
  const info=await observe(page,async ({mxid,old})=>{
    const client=window.mxMatrixClientPeg.get();if(client.getUserId()!==mxid)return null;
    const crypto=client.getCrypto(), current=client.getDeviceId(), original=old??current;
    const devices=await crypto.getUserDeviceInfo([mxid],true), keys=devices.get(mxid)?.get(original)?.keys;
    const verification=await crypto.getDeviceVerificationStatus(mxid,original);
    const backup=await crypto.getKeyBackupInfo(), trust=await crypto.isKeyBackupTrusted(backup);
    return {current,original,signed:verification?.signedByOwner,verified:verification?.crossSigningVerified,ed:keys?.get('ed25519:'+original),curve:keys?.get('curve25519:'+original),
      master:await crypto.getCrossSigningKeyId('master'),version:backup.version,active:await crypto.getActiveSessionBackupVersion(),
      backupKey:backup.auth_data.public_key,trusted:trust.trusted,matches:trust.matchesDecryptionKey};
  },{mxid,old:original?.device});
  const witness=C.deviceWitness(info,original?.device);
  if(original)need(Object.entries(witness).every(([k,v])=>v===original[k]));return witness;
}
async function create(page,lane) {
  await button(page,'Add room').click();await page.getByText('New room',{exact:true}).click();
  const d=dialog(page);await d.getByLabel('Room name',{exact:true}).fill(title);
  // Refuse different defaults, don't toggle an unknown privacy/encryption control.
  await d.getByText('Private room',{exact:true}).waitFor();
  lane.arm('create-room',null);
  const [ack]=await Promise.all([page.waitForResponse(r=>r.url()===C.matrix+'/_matrix/client/v3/createRoom' && r.request().method()==='POST'),button(d,'Create room').click()]);
  need(ack.status()===200);const {room_id}=await ack.json();
  await page.waitForURL(u=>u.origin===chat && u.hash.startsWith('#/room/'));
  lane.consumed();const room=decodeURIComponent(new URL(page.url()).hash.slice('#/room/'.length));need(C.roomId(room) && room===room_id);return room;
}
async function invite(page,lane,room,member) {
  await button(page,'Invite to this room').click();const d=dialog(page);
  await d.getByRole('textbox').fill(member);await d.getByText(member,{exact:true}).click();
  lane.arm('invite-member',room);await button(d,'Invite').click();await d.waitFor({state:'hidden'});lane.consumed();
}
async function join(page,lane,room,actors) {
  await page.goto(roomURL(room));
  await page.waitForFunction(({room,sender,recipient})=>{const r=window.mxMatrixClientPeg.get().getRoom(room);
    const invite=r?.currentState.getStateEvents('m.room.member',recipient);
    return r?.getMyMembership()==='invite' && invite?.getSender()===sender && invite.getContent().membership==='invite';
  },{room,sender:actors.creator.mxid,recipient:actors.member.mxid});
  await page.getByText(title,{exact:true}).first().waitFor();const accept=button(page,'Accept');await accept.waitFor();
  lane.arm('join-room',room);await accept.click();await page.waitForFunction(id=>window.mxMatrixClientPeg.get().getRoom(id)?.getMyMembership()==='join',room);lane.consumed();
}
async function members(page,room,actors) {
  const row=await observe(page,id=>{
    const r=window.mxMatrixClientPeg.get().getRoom(id), get=t=>r.currentState.getStateEvents(t,'')?.getContent();
    return {rules:get('m.room.join_rules')?.join_rule,algorithm:get('m.room.encryption')?.algorithm,history:get('m.room.history_visibility')?.history_visibility,
      joined:r.getMembersWithMembership('join').map(m=>({who:m.userId,event:m.events.member.getId()})).sort((a,b)=>a.who<b.who?-1:1),
      invited:r.getMembersWithMembership('invite').map(m=>m.userId)};
  },room);return C.membership(row,actors);
}
// Do not identify a person by a display name or avatar. Open the filtered stock
// member card and read its full MXID, in addition to the membership event IDs.
async function roster(page,actors) {
  await button(page,'Room info').click();const panel=page.locator('.mx_RightPanel');
  await panel.getByRole('button',{name:/^People(?:\s*\(2\))?$/}).click();
  for(const role of ['creator','member']) {
    const list=panel.locator('.mx_MemberList'), search=list.getByRole('textbox');
    await search.fill(actors[role].mxid);const row=list.locator('.mx_EntityTile:visible');await row.click();
    await panel.locator('.mx_UserInfo').getByText(actors[role].mxid,{exact:true}).waitFor();await button(panel,'Back').click();
  }
  await button(panel,'Close').click();
}
async function send(page,lane,room) {
  const box=page.locator('.mx_RoomView [contenteditable=true][role=textbox]');await box.fill(text);
  lane.arm('send-original',room);
  const prefix=C.matrix+'/_matrix/client/v3/rooms/'+encodeURIComponent(room)+'/send/m.room.encrypted/';
  const [ack]=await Promise.all([page.waitForResponse(r=>r.url().startsWith(prefix) && r.request().method()==='PUT'),box.press('Enter')]);
  need(ack.status()===200);const {event_id}=await ack.json();need(C.eventId(event_id));lane.consumed();return event_id;
}
async function readTile(page,room,event,creator,curve) {
  // Start from the actual rendered tile. A duplicate in search, composer, toast,
  // different event, different room or local echo cannot satisfy this check.
  need(C.eventId(event));await page.goto(roomURL(room,event));
  const tile=page.locator('.mx_RoomView .mx_EventTile[data-event-id]').and(page.locator(`[data-event-id="${event}"]`));
  const body=tile.locator('.mx_EventTile_body');await body.waitFor();need((await body.innerText()).trim()===text);
  const id=await tile.getAttribute('data-event-id');need(event===id);
  const row=await observe(page,async ({room,id})=>{
    if (decodeURIComponent(location.hash.split('/')[2])!==room) return null;
    const e=window.mxMatrixClientPeg.get().getRoom(room)?.findEventById(id);if(!e)return null;
    const w=e.getWireContent(), hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(w.ciphertext));
    if(typeof w.ciphertext!=='string' || !w.ciphertext.length || 'body' in w || (w.sender_key && w.sender_key!==e.getSenderKey()))return null;
    return {room:e.getRoomId(),id:e.getId(),sender:e.getSender(),wire:e.getWireType(),algorithm:w.algorithm,
      senderKey:e.getSenderKey(),session:w.session_id,cipher:Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join(''),
      type:e.getType(),msgtype:e.getContent().msgtype,body:e.getContent().body,failed:e.isDecryptionFailure()};
  },{room,id});need(row?.id===id);return C.eventWitness(row,room,creator,curve);
}
// Secondary read-only proof: active backup contains THIS Megolm session, not
// merely some backup version. Do not export backup contents or bearer material.
async function backedSession(page,post,mxid) {
  const evidence=await observe(page,async ({post,mxid})=>{
    const c=window.mxMatrixClientPeg.get();if(c.getUserId()!==mxid)return null;
    const version=await c.getCrypto().getActiveSessionBackupVersion();if(!version)return null;
    const path='/room_keys/keys/'+encodeURIComponent(post.room)+'/'+encodeURIComponent(post.session);
    const entry=await c.http.authedRequest('GET',path,{version});
    const enc=entry.session_data;if(!enc || !['ephemeral','mac','ciphertext'].every(k=>typeof enc[k]==='string' && enc[k].length>0))return null;
    const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify([version,enc.ephemeral,enc.mac,enc.ciphertext])));
    return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
  },{post,mxid});need(C.digest(evidence));return evidence;
}
async function denied(page,room,mxid) {
  const target=roomURL(room);await actor(page,mxid);await page.goto(target);
  // No Join attempt. A generic error, discoverable preview or sign-in challenge isn't a refusal.
  const reason=page.locator('.mx_RoomView,.mx_RoomPreviewBar,[role=dialog]').getByText(/^(?:You are not invited to this room\.?|You do not have permission to view this room\.?)$/i);
  await reason.waitFor();await actor(page,mxid);need(decodeURIComponent(new URL(page.url()).hash)==='#/room/'+room);
  const visible=await page.locator('body').innerText();need(!visible.includes(title) && !visible.includes(text) &&
    await page.locator('.mx_RoomView .mx_EventTile').count()===0 && await button(page,'Accept').count()===0);
  const membership=await observe(page,id=>window.mxMatrixClientPeg.get().getRoom(id)?.getMyMembership()??null,room);
  need(membership===null || membership==='leave');
}
module.exports={actor,keys,device,create,invite,join,members,roster,send,readTile,backedSession,denied};

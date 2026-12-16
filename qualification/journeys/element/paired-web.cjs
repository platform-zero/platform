'use strict';
// Chromium side of the phone handoff. Redacted line protocol carries only disposable room/event evidence.
const readline=require('node:readline'),assert=require('node:assert/strict');
const C=require('./client.cjs');
const emit=o=>console.log('PAIR '+JSON.stringify(o));
// This new room has one phone author and exactly one intended reply. Repeated
// delivery of one event in sync is normal; two distinct event IDs are not.
async function checkReply(msg,seen,phoneEvent){
 assert.equal(await msg.count(),1,'expected a single decrypted reply');
 const id=await msg.evaluate(n=>n.closest('[data-event-id]')?.getAttribute('data-event-id'));
 assert.ok(id===phoneEvent&&seen.size===1&&seen.has(id),'ambiguous encrypted phone reply');
}
// Read the existing decrypted event in the peer's own client. A second
// ordinary message with a matching body is not a reply to this proposal.
function boundReply({room,phoneEvent,webEvent,sender}){
 const event=window.mxMatrixClientPeg.get().getRoom(room)?.findEventById(phoneEvent);
 const content=event?.getContent(),relation=content?.['m.relates_to'];
 return event?.getId()===phoneEvent&&event.getSender()===sender&&event.isEncrypted()&&
   event.getType()==='m.room.message'&&content?.msgtype==='m.text'&&
   relation?.['m.in_reply_to']?.event_id===webEvent&&!relation.rel_type;
}
async function run(){
 const b=await C.launch(C.chat), input=readline.createInterface({input:process.stdin,terminal:false}), lines=input[Symbol.asyncIterator]();
 const wait=async cmd=>{const x=await lines.next();assert.equal(x.done,false);assert.equal(x.value,cmd)};
 try{
  const direct=process.argv.includes('--direct');
  const a=await C.login(b,'member-a',{direct}),name=C.fresh('Project chat'),room=await C.create(a,name),hello=C.fresh('Proposal'),reply=C.fresh('Agreed');
  await C.invite(a,room,'member-b');emit({phase:'invited',room,name,hello,reply});await wait('joined');
  const seen=new Set(),pending=new Set();let incomplete=false;
  function sync(r){
    const u=new URL(r.url());if(u.origin!=='https://'+C.hs||!u.pathname.endsWith('/sync')||r.status()!==200)return;
    const read=r.json().then(body=>{
      const update=body.rooms?.join?.[room]?.timeline;
      if(update?.limited)incomplete=true;
      for(const e of update?.events||[])if(e.type==='m.room.encrypted'&&e.sender===C.mxid('member-b')){
        if(e.content?.algorithm!=='m.megolm.v1.aes-sha2'||!e.content?.ciphertext)incomplete=true;
        seen.add(e.event_id);
      }
    }).catch(()=>{incomplete=true;}).finally(()=>pending.delete(read));
    pending.add(read);
  }
  a.on('response',sync);
  const webEvent=await C.send(a,room,hello);emit({phase:'sent',webEvent});await wait('replied');
  const msg=a.getByText(reply,{exact:true});await msg.waitFor({timeout:45000});const phoneEvent=await msg.evaluate(n=>n.closest('[data-event-id]')?.getAttribute('data-event-id'));
  assert.match(phoneEvent,/^\$[\w+/=-]+$/);const end=Date.now()+15000;while(!seen.has(phoneEvent)&&Date.now()<end)await a.waitForTimeout(200);assert.ok(seen.has(phoneEvent),'reply is not the observed encrypted event from Bob');
  const visitor=await C.login(b,'nonmember',{direct});const outsider=await C.denied(visitor,room,[hello,reply]);
  a.off('response',sync);await Promise.all(pending);
  assert(!incomplete,'incomplete room sync');await checkReply(msg,seen,phoneEvent);
  assert.equal(await a.evaluate(boundReply,{room,phoneEvent,webEvent,sender:C.mxid('member-b')}),true,'wrong reply parent');
  emit({phase:'received',phoneEvent,webEvent,room,outsider});
 }finally{input.close();await b.close();}
}
module.exports={checkReply,boundReply};
if(require.main===module)run().catch(e=>{console.error('FAIL Element paired web',e.name,e.stack?.match(/(?:client|paired-web)\.cjs:\d+/)?.[0]);process.exitCode=1;});

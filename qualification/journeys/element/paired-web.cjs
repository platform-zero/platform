'use strict';
const supervision=require('../../journey_core/progress.cjs');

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
// Only fixed phase labels go to the phone driver; never include event data.
const stages=new Set(require('./reply-stages.json'));
function mark(label){assert(stages.has(label));console.log('STEP '+label);}
async function denyRoom(browser,caller,room,direct,secrets=[],step=()=>{}){
  step('reply-visitor');
  const visitor=await C.login(browser,'nonmember',{direct});
  assert.notEqual(visitor.context(),caller.context());
  assert.equal(await visitor.evaluate(()=>window.mxMatrixClientPeg.get().getUserId()),C.mxid('nonmember'));
  step('reply-denial');
  const denial=await C.denied(visitor,room,secrets);
  assert.equal(denial,403);
  await visitor.context().close();
  return denial;
}
async function run(){
 const b=await C.launch(C.chat), input=readline.createInterface({input:process.stdin,terminal:false}), lines=input[Symbol.asyncIterator]();
 const wait=async cmd=>{const x=await lines.next();assert.equal(x.done,false);assert.equal(x.value,cmd)};
 try{
  const direct=process.argv.includes('--direct');
  const a=await C.login(b,'member-a',{direct}),name=C.fresh('Project chat'),room=await C.create(a,name),hello=C.fresh('Proposal'),reply=C.fresh('Agreed');
  await C.invite(a,room,'member-b');emit({phase:'invited',room,name,hello,reply});await wait('joined');
  const seen=new Set(),pending=new Set(),failures=new Set();
  function sync(r){
    const u=new URL(r.url());if(u.origin!=='https://'+C.hs||!u.pathname.endsWith('/sync')||r.status()!==200)return;
    const read=r.json().then(body=>{
      const update=body.rooms?.join?.[room]?.timeline;
      if(update?.limited)failures.add('reply-gap');
      for(const e of update?.events||[])if(e.type==='m.room.encrypted'&&e.sender===C.mxid('member-b')){
        if(e.content?.algorithm!=='m.megolm.v1.aes-sha2'||!e.content?.ciphertext)failures.add('reply-ciphertext');
        seen.add(e.event_id);
      }
    }).catch(()=>failures.add('reply-unreadable')).finally(()=>pending.delete(read));
    pending.add(read);
  }
  a.on('response',sync);
  const webEvent=await C.send(a,room,hello);emit({phase:'sent',webEvent});await wait('replied');
  mark('reply-visible');
  const msg=a.getByText(reply,{exact:true});await msg.waitFor({timeout:supervision.limit(45000)});
  mark('reply-event');
  const phoneEvent=await msg.evaluate(n=>n.closest('[data-event-id]')?.getAttribute('data-event-id'));
  assert.match(phoneEvent,/^\$[\w+/=-]+$/);
  mark('reply-sync');
  const end=supervision.until(performance.now(),15000);
  while(!seen.has(phoneEvent)&&performance.now()<end)await a.waitForTimeout(200);
  assert.ok(seen.has(phoneEvent),'reply is not the observed encrypted event from Bob');
  const outsider=await denyRoom(b,a,room,direct,[hello,reply],mark);
  mark('reply-drain');a.off('response',sync);await Promise.all(pending);
  if(failures.size){mark([...failures].sort()[0]);throw Error('incomplete room sync');}
  mark('reply-unique');await checkReply(msg,seen,phoneEvent);
  mark('reply-parent');
  assert.equal(await a.evaluate(boundReply,{room,phoneEvent,webEvent,sender:C.mxid('member-b')}),true,'wrong reply parent');
  emit({phase:'received',phoneEvent,webEvent,room,outsider});
 }finally{input.close();await b.close();}
}
module.exports={checkReply,boundReply,denyRoom};
if(require.main===module)run().catch(e=>{console.error('FAIL Element paired web',e.name,e.stack?.match(/(?:client|paired-web)\.cjs:\d+/)?.[0]);process.exitCode=1;});

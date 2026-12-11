'use strict';
// Chromium side of the phone handoff. Redacted line protocol carries only disposable room/event evidence.
const readline=require('node:readline'),assert=require('node:assert/strict');
const C=require('./client.cjs');
const emit=o=>console.log('PAIR '+JSON.stringify(o));
async function run(){
 const b=await C.launch(C.chat), input=readline.createInterface({input:process.stdin,terminal:false}), lines=input[Symbol.asyncIterator]();
 const wait=async cmd=>{const x=await lines.next();assert.equal(x.done,false);assert.equal(x.value,cmd)};
 try{
  const direct=process.argv.includes('--direct');
  const a=await C.login(b,'member-a',{direct}),name=C.fresh('Project chat'),room=await C.create(a,name),hello=C.fresh('Proposal'),reply=C.fresh('Agreed');
  await C.invite(a,room,'member-b');emit({phase:'invited',room,name,hello,reply});await wait('joined');
  const seen=new Set();
  a.on('response',async r=>{try{const u=new URL(r.url());if(u.origin!=='https://'+C.hs||!u.pathname.endsWith('/sync')||r.status()!==200)return;
    const timeline=(await r.json()).rooms?.join?.[room]?.timeline?.events||[];
    for(const e of timeline)if(e.type==='m.room.encrypted'&&e.sender===C.mxid('member-b')&&e.content?.algorithm==='m.megolm.v1.aes-sha2'&&e.content?.ciphertext)seen.add(e.event_id);
  }catch{/* a closing tab may cancel its final sync */}});
  const webEvent=await C.send(a,room,hello);emit({phase:'sent',webEvent});await wait('replied');
  const msg=a.getByText(reply,{exact:true});await msg.waitFor({timeout:45000});const phoneEvent=await msg.evaluate(n=>n.closest('[data-event-id]')?.getAttribute('data-event-id'));
  assert.match(phoneEvent,/^\$[\w+/=-]+$/);const end=Date.now()+15000;while(!seen.has(phoneEvent)&&Date.now()<end)await a.waitForTimeout(200);assert.ok(seen.has(phoneEvent),'reply is not the observed encrypted event from Bob');
  const visitor=await C.login(b,'nonmember',{direct});const outsider=await C.denied(visitor,room,[hello,reply]);
  emit({phase:'received',phoneEvent,webEvent,room,outsider});
 }finally{input.close();await b.close();}
}
run().catch(e=>{console.error('FAIL Element paired web',e.name,e.stack?.match(/(?:client|paired-web)\.cjs:\d+/)?.[0]);process.exitCode=1;});

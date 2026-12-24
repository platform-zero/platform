'use strict';
// Normal Element Web peer for the signed Element X client. No app state crosses devices.
const readline=require('node:readline'), assert=require('node:assert/strict');
const {launch,observe,join,media,watchLeave}=require('./web.cjs');
const {until}=require('./peer.cjs');
const C=require('../element/client.cjs');
const {denyRoom}=require('../element/paired-web.cjs');
async function run(){
  const browser=await launch('alice'), input=readline.createInterface({input:process.stdin,terminal:false}),lines=input[Symbol.asyncIterator]();
  const wait=async value=>{const r=await lines.next();assert.equal(r.done,false);assert.equal(r.value,value)};
  const emit=x=>console.log('PAIR '+JSON.stringify(x));
  try{
    const direct=process.env.PW_LIVEKIT_MODE==='direct';
    const p=await C.login(browser,'member-a',{direct}),name=C.fresh('Private call'),room=await C.create(p,name);
    const denial=await denyRoom(browser,p,room,direct);
    await C.invite(p,room,'member-b');emit({phase:'invited',name,room,denial});await wait('joined');
    await observe(p);await join(p,()=>emit({phase:'lobby',room}));emit({phase:'calling',room});await wait('answered');
    const received=await media(p,'alice');
    const left=await watchLeave(p,room,'member-a');
    emit({phase:'decoded',received});await wait('hung-up');
    await until(18000,left);emit({phase:'ended',room});
  }finally{input.close();await browser.close()}
}
module.exports={denyRoom};
if(require.main===module)run().catch(e=>{console.error('FAIL phone browser peer',e.name,e.stack?.match(/(?:phone-web|client|web)\.cjs:\d+/)?.[0]);process.exitCode=1});

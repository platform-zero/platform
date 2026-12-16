'use strict';
// Normal Element Web peer for the signed Element X client. No app state crosses devices.
const readline=require('node:readline'), assert=require('node:assert/strict');
const {launch,observe,join,media,widget,measure}=require('./web.cjs');
const C=require('../element/client.cjs');
async function run(){
  const browser=await launch('alice'), input=readline.createInterface({input:process.stdin,terminal:false}),lines=input[Symbol.asyncIterator]();
  const wait=async value=>{const r=await lines.next();assert.equal(r.done,false);assert.equal(r.value,value)};
  const emit=x=>console.log('PAIR '+JSON.stringify(x));
  try{
    const p=await C.login(browser,'member-a',{direct:process.env.PW_LIVEKIT_MODE==='direct'}),name=C.fresh('Private call'),room=await C.create(p,name);
    await C.invite(p,room,'member-b');emit({phase:'invited',name,room});await wait('joined');
    await observe(p);await join(p,()=>emit({phase:'lobby',room}));emit({phase:'calling',room});await wait('answered');
    const received=await media(p,'alice');emit({phase:'decoded',received});await wait('hung-up');
    let left=false;for(let i=0;i<45;i++){await p.waitForTimeout(400);const r=await measure(p);if(!widget(p)||!r.rgb){left=true;break}}
    assert(left,'phone video still received after hang-up');emit({phase:'ended',room});
  }finally{input.close();await browser.close()}
}
run().catch(e=>{console.error('FAIL phone browser peer',e.name,e.stack?.match(/(?:phone-web|client|web)\.cjs:\d+/)?.[0]);process.exitCode=1});

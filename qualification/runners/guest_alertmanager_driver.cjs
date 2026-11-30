'use strict';
const {launch, fresh, need} = require('./guest_multi_origin.cjs');
const {silencePhase} = require('./guest_alertmanager_phase.cjs');
const {AUTH,EDGE,APP} = require('./guest_alertmanager_contract.cjs');
const origins=[AUTH,EDGE,APP];
async function run(modulePath,binary,mode,recv,send) {
  const browser=await launch(modulePath,binary,origins);
  try {
    if(mode==='untrusted') {
      const rejected=[];
      for(const o of origins) await fresh(browser,origins,AUTH,(u,m)=>u.href===o+'/' && m==='GET',async page=>{
        try { await page.goto(o+'/'); } catch(e) { need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID')); rejected.push(o); }
      });
      need(rejected.length===3); send({untrusted:rejected}); return;
    }
    need(mode==='silence'); const {witness,...input}=await recv(); need(typeof witness==='string' && witness.length<=4096);
    const pin=await silencePhase({...input,witnessBytes:Buffer.from(witness),browser,
      journal:async key=>{send({intent:key}); need((await recv()).reserved===key);},
      originalFactor:async (role,slot)=>{send({role,slot}); return (await recv()).value;}});
    send({pin});
  } finally {await browser.close();}
}
if(require.main===module) {
  const input=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const recv=async()=>{const line=await input.next(); need(!line.done && line.value.length<=8192); return JSON.parse(line.value);};
  run(...process.argv.slice(2),recv,p=>process.stdout.write(JSON.stringify(p)+'\n')).catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
}
module.exports={run};

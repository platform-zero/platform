'use strict';
// Only the private v2 relay child uses this pipe. No URL, persona or JS accepted on argv.
const {launch,need} = require('./guest_multi_origin.cjs');
const {origin,people} = require('./guest_sogo_contract.cjs');
const {runPhase} = require('./guest_sogo_phase.cjs');
async function main(){
  const [pw,binary,mode]=process.argv.slice(2);need(['untrusted','journey'].includes(mode));
  const browser=await launch(pw,binary,[origin]);
  try {
    if(mode==='untrusted') {
      const page=await browser.newPage();let untrusted=false;
      try {await page.goto(origin+'/');}catch(e){untrusted=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID');}
      need(untrusted);process.stdout.write('{"untrusted":true}\n');return;
    }
    const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
    const receive=async()=>JSON.parse((await lines.next()).value);
    const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
    const q=await receive();
    const observed=await runPhase(browser,q,async role=>{
      need(Object.hasOwn(people,role));send({actor:role});return (await receive()).value;
    },q.phase==='install'?async action=>{send({intent:action});need((await receive()).armed===action);}:null);
    send({observed});
  } finally {await browser.close();}
}
main().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());

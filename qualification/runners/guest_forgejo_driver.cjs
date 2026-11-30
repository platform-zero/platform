'use strict';
// Child of guest_https_relay.driver only. Private stdin/stdout pipes, no case
// credential paths, sessions, CLI passwords, screenshots, errors or traces.
const {launch,need}=require('./guest_multi_origin.cjs');
const C=require('./guest_forgejo_contract.cjs');
const {forgejoPhase}=require('./guest_forgejo_phase.cjs');
const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const receive=async()=>{const {done,value}=await lines.next(); need(!done && value.length<=4096); return JSON.parse(value);};
const send=m=>process.stdout.write(JSON.stringify(m)+'\n');
async function main() {
  const [pw,elf,mode]=process.argv.slice(2); need(process.argv.length===5 && ['run','untrusted'].includes(mode));
  const browser=await launch(pw,elf,[C.origin]);
  try {
    if(mode==='untrusted') {
      const page=await browser.newPage(); let refused=false;
      try { await page.goto(C.origin+C.login); } catch(e) { refused=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'); }
      need(refused); send({untrusted:true}); return;
    }
    const msg=await receive(); need(Object.keys(msg).sort().join(',')==='journalRoot,original,phase,pin');
    const custody=async(role,op)=>{send({role,op}); const reply=await receive();
      need(Object.keys(reply).join(',')==='value'); return reply.value;};
    send(await forgejoPhase({...msg,browser,custody}));
  } finally { await browser.close(); }
}
main().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());

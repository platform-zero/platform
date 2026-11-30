'use strict';
// Only a child of guest_https_relay.driver in the verified loopback namespace.
const fs=require('node:fs'),path=require('node:path');
const {launch,fresh,need}=require('./guest_multi_origin.cjs');
const {origins,grafanaPhase}=require('./guest_grafana_phase.cjs'),C=require('./guest_grafana_contract.cjs');
async function main(){const [modulePath,elf,mode]=process.argv.slice(2);
  need(process.argv.length===5 && ['untrusted','journey'].includes(mode) && process.getuid()!==0 &&
    [modulePath,elf].every(p=>path.isAbsolute(p) && p===fs.realpathSync(p)) && path.basename(modulePath)==='playwright');
  for(const fd of [0,1]){const s=fs.fstatSync(fd);need(s.isFIFO() || s.isSocket());}
  need(fs.readFileSync('/proc/net/dev','utf8').trim().split('\n').slice(2).map(l=>l.split(':')[0].trim()).join(',')==='lo');
  process.umask(0o077);const send=m=>process.stdout.write(JSON.stringify(m)+'\n');
  const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const recv=async()=>{const s=(await lines.next()).value;need(typeof s==='string' && s.length<=16384);return JSON.parse(s);};
  if(mode==='untrusted'){const browser=await launch(modulePath,elf,origins);try{for(const origin of origins){
    await fresh(browser,[origin],origin,(u,m)=>u.href===origin+'/' && m==='GET',async page=>{let denied=false;
      try{await page.goto(origin+'/');}catch(e){denied=e.message.includes('net::ERR_CERT_AUTHORITY_INVALID');}need(denied);});}}
    finally{await browser.close();}send({untrusted:origins});return;}
  const packet=await recv();need(C.keys(packet,['phase','site','actors','original','originalPin','journalRoot','predecessor']));C.input(packet);
  const browser=await launch(modulePath,elf,origins);let oracle;
  try{oracle=await grafanaPhase({...packet,browser,custody:async(role,grant,detail={})=>{send({role,grant,...detail});
    const answer=await recv();need(C.keys(answer,['value']));return answer.value;}});}finally{await browser.close();}
  send({oracle}); // private pipe, not a phase result or public artifact
}
if(require.main===module)main().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());

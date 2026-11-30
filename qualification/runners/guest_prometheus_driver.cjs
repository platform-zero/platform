'use strict';
// Private child of the pinned v2 relay only. No guest socket or existing session input.
const fs=require('node:fs'),path=require('node:path');
const {launch,fresh,need}=require('./guest_multi_origin.cjs');
const {phase,origins}=require('./guest_prometheus_phase.cjs');
async function main() {
  const [modulePath,elf,mode]=process.argv.slice(2);
  need(process.argv.length===5 && ['untrusted','journey'].includes(mode) && process.getuid()!==0 &&
    [modulePath,elf].every(p=>path.isAbsolute(p) && p===fs.realpathSync(p)) && path.basename(modulePath)==='playwright' &&
    fs.readFileSync('/proc/net/dev','utf8').trim().split('\n').slice(2).map(s=>s.split(':')[0].trim()).join(',')==='lo');
  for(const fd of [0,1]) { const s=fs.fstatSync(fd);need(s.isFIFO() || s.isSocket()); }
  const send=p=>process.stdout.write(JSON.stringify(p)+'\n');
  const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const receive=async()=>{const s=(await lines.next()).value;need(typeof s==='string' && s.length<=16384);return JSON.parse(s);};
  const browser=await launch(modulePath,elf,origins);
  let result;
  try {
    if(mode==='untrusted') {
      for(const o of origins) await fresh(browser,[o],o,(u,m)=>m==='GET' && u.href===o+'/',async page=>{
        let refused=false;try {await page.goto(o+'/');}catch(e){refused=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID');}need(refused);
      });result={untrusted:'three-private-origins'};
    } else {
      const packet=await receive();
      const ask=async p=>{send(p);const r=await receive();need(Object.keys(r).length===1 && Object.hasOwn(r,'value'));return r.value;};
      result=await phase({...packet,browser,journal:packet.phase==='first-use'?(role,intent,phaseIntent)=>ask({role,intent,phaseIntent}):null,
        custody:(role,grant,seed)=>ask({role,grant,...(seed===undefined?{}:{seed})})});
    }
  } finally {await browser.close();}
  send(result); // bounded private pipe; no error contents or credential/session projection
}
if(require.main===module) main().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());

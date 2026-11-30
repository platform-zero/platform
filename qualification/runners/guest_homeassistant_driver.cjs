'use strict';
const {need,launch}=require('./guest_multi_origin.cjs');
const {runHome}=require('./guest_homeassistant_browser.cjs');
const {attended}=require('./guest_homeassistant_attended.cjs');
const origins=['https://auth.p0.home.arpa','https://keycloak-auth.p0.home.arpa','https://home.p0.home.arpa'];
async function drive(browser,mode,recv,send){
  if(mode==='untrusted'){
    for(const o of origins){const p=await browser.newPage();try {await p.goto(o);throw Error('unexpected-trust');}
      catch(e){need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));}finally{await p.close();}}
    send({untrusted:true});return;
  }
  const p=await recv();const ask=async(role,op,fields={})=>{send({role,op,...fields});const {value}=await recv();need(typeof value==='string');return value;};
  if(mode==='attended'){const native=await attended(browser,p,ask);send({native});}
  else {need(mode==='workflow');const oracle=await runHome({...p,browser,custody:ask});send({oracle});}
}
async function main(){
  const [module,binary,mode]=process.argv.slice(2);need(['untrusted','workflow','attended'].includes(mode));
  const line=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const browser=await launch(module,binary,origins,mode==='attended');try{
    await drive(browser,mode,async()=>{const l=await line.next();need(!l.done && l.value.length<=16384);return JSON.parse(l.value);},v=>process.stdout.write(JSON.stringify(v)+'\n'));
  }finally{await browser.close();process.stdin.destroy();}
}
if(require.main===module)main().catch(()=>{process.exitCode=1;process.stdin.destroy();});
module.exports={drive};

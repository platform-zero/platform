'use strict';
const {launch,fresh,need}=require('./guest_multi_origin.cjs');
const {projectPhase,MAS,AUTH,CHAT,MATRIX}=require('./guest_mas_phase.cjs');
const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const receive=async()=>JSON.parse((await lines.next()).value),send=x=>process.stdout.write(JSON.stringify(x)+'\n');
async function main(){
  const [pw,elf,mode]=process.argv.slice(2);need(['untrusted','run'].includes(mode));
  const origins=[MAS,AUTH,CHAT,MATRIX], b=await launch(pw,elf,origins);
  try{
    if(mode==='untrusted'){
      for(const origin of origins){const p=await b.newPage();try{await p.goto(origin);throw Error('trusted');}catch(e){need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));}finally{await p.close();}}
      send({untrusted:true});return;
    }
    const input=await receive();
    const visit=(role,policy,run)=>{send({enter:role});return fresh(b,origins,MATRIX,policy,run);};
    const io=(role,g)=>{
      async function ask(op,data=null){send({role,op,data});return (await receive()).value;}
      return {armForm:url=>{need(!g.form);g.form=url;},initial:()=>ask('initial'),replacement:()=>ask('replacement'),
        enrollSha256:(_,seed)=>ask('seed',seed),originalVerificationLink:async()=>{g.link=await ask('link');return g.link;},
        originalPassword:()=>ask('original-password'),originalOtp:()=>ask('original-otp'),cookies:()=>ask('cookies'),
        sealCookies:rows=>ask('seal-cookies',rows)};
    };
    send({observations:await projectPhase(input,visit,io)});
  }finally{await b.close();}
}
main().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());

'use strict';
const {launch,fresh,need}=require('./guest_multi_origin.cjs');
const {chatPhase}=require('./guest_element_phase.cjs'), C=require('./guest_element_contract.cjs');
const {guard,signIn}=require('./guest_element_login.cjs');
const {elementFirstUse}=require('./guest_mas_enrollment.cjs');
const origins=[C.chat,C.matrix,'https://auth.p0.home.arpa','https://matrix-auth.p0.home.arpa'];
const peers=['member-a','member-b','nonmember'];
async function run(modulePath,elf,mode,recv,send){
 const browser=await launch(modulePath,elf,origins);
 try {
  if(mode==='untrusted'){
   for(const o of origins){const p=await browser.newPage();try{await p.goto(o);throw Error('trusted');}catch(e){need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));}finally{await p.close();}}
   send({untrusted:true});return;
  }
  need(mode==='run');const input=await recv(),{phase,root,roster,policy}=input;
  async function ask(role,op,v){send(v===undefined?{role,op}:{role,op,value:v});return (await recv()).value;}
  if(phase==='install'){
   const peerRoster=Object.fromEntries(peers.map((r,i)=>[r,roster[C.roles[i]]]));
   for(const [i,r] of C.roles.entries()){
    const g=guard(r,roster,true);const custody={initial:()=>ask(r,'initial'),replacement:()=>ask(r,'replacement'),
      enrollSha256:(_,v)=>ask(r,'enroll',v),originalVerificationLink:()=>ask(r,'verify')};
    await fresh(browser,origins.slice(2),origins[2],g.policy,page=>elementFirstUse(page,peers[i],peerRoster,custody,root,policy,g),true);
   }
  }
  send({op:'links'});const {value:actors}=await recv(), bindings=C.identityPins(input.site,actors);
  const custody={sealNew:async(r,b,k)=>{need(b===bindings[r] && await ask(r,'seal',k)===true);},openOriginal:(r,b)=>{need(b===bindings[r]);return ask(r,'recover');}};
  const link=r=>{const g=guard(r,roster,false,input.original?.accounts[r].device);return {policy:g.policy,signIn:p=>signIn(p,r,actors[r],roster[r],g,ask)};};
  const witness=await chatPhase({...input,browser,actors,custody,link,journalRoot:phase==='install'?root:null});send({op:'witness',witness});
 }finally{await browser.close();}
}
if(require.main===module){const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
 run(...process.argv.slice(2),async()=>JSON.parse((await lines.next()).value),v=>process.stdout.write(JSON.stringify(v)+'\n')).catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());}
module.exports={run};

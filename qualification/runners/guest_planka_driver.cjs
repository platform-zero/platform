'use strict';
const {launch}=require('./guest_multi_origin.cjs');
const {ORIGIN,fromPolicy,need,exact}=require('./guest_planka_custody.cjs');
const {attendedInstall,passwordReader}=require('./guest_planka_attended.cjs');
const {plankaPhase}=require('./guest_planka_phase.cjs');
async function main(){const [pw,elf,mode]=process.argv.slice(2);need(process.argv.length===5 && ['run','untrusted'].includes(mode),'driver mode');
 const browser=await launch(pw,elf,[ORIGIN]);try{
 if(mode==='untrusted'){const page=await browser.newPage();try{await page.goto(ORIGIN);throw Error('already trusted');}catch(e){need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'),'wrong trust failure');}finally{await page.close();}return {untrusted:true};}
 const chunks=[];let n=0;for await(const bytes of process.stdin){need((n+=bytes.length)<=131072,'driver inputs');chunks.push(bytes);}
 const args=JSON.parse(Buffer.concat(chunks));need(exact(args,['phase','root','binding','originalPin','policy']),'foreign driver input');
 args.policy=Buffer.from(args.policy,'base64');const b=fromPolicy(args.binding,args.policy);
 if(args.phase==='install')await attendedInstall(args);
 return await plankaPhase({...args,browser,password:passwordReader(args.root,b)});
 }finally{await browser.close();}}
main().then(r=>process.stdout.write(JSON.stringify(r)+'\n')).catch(()=>{process.exitCode=1;});

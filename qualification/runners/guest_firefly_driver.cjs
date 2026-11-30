'use strict';
// Internal child of the isolated v2 worker. Never print URLs, errors or secrets.
const {launch,need}=require('./guest_multi_origin.cjs');
const F=require('./guest_firefly_phase.cjs');
const {requireStockHandlers}=require('./guest_firefly_wire.cjs');
const {CORE,issuer}=require('./guest_firefly_login.cjs');
const origins=[CORE,new URL(issuer).origin];
async function run(modulePath,elf,mode,recv,send) {
    if(mode==='stock') {
        try {requireStockHandlers();} catch(e) {
            if(e.message==='selected-r5-refuses-core-6.7.9-browser-autocomplete-and-withdrawal') {
                send({refused:e.message});return;
            }
            throw e;
        }
        send({compatible:true});return;
    }
    if(mode==='project') {
        const {site,policy,policySha256,realm,ack}=await recv();
        const projection=F.projectRoster(site,Buffer.from(policy,'base64'),policySha256,realm,ack);
        send({projection,binding:F.actorBinding(projection)});return;
    }
    need(['untrusted','run'].includes(mode));
    const args=mode==='run'?await recv():null;
    if(args?.phase==='install')requireStockHandlers();
    const browser=await launch(modulePath,elf,origins);
    try {
        if(!args) {
            for(const origin of origins){const page=await browser.newPage();try {await page.goto(origin);throw Error('trusted');}
                catch(e){need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));}finally{await page.close();}}
            send({untrusted:true});return;
        }
        const ask=async(role,op,extra={})=>{send({role,op,...extra}); const r=await recv();need(typeof r.value==='string');return r.value;};
        const custody={password:r=>ask(r,'password'),replacement:r=>ask(r,'replacement'),enrollTotp:(r,seed)=>ask(r,'enroll',{seed}),
            originalTotp:r=>ask(r,'otp'),verificationLink:r=>ask(r,'link')};
        const original=await F.financePhase({...args,browser,custody}); send({original});
    }finally{await browser.close();}
}
if(require.main===module){
    const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
    run(...process.argv.slice(2),async()=>JSON.parse((await lines.next()).value),x=>process.stdout.write(JSON.stringify(x)+'\n'))
        .catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
}
module.exports={run};

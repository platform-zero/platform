'use strict';
// Internal, pinned host subprocess of an admitted lifecycle, not an appliance
// launcher. No existing site/URL, operator login, generic request or export.
const os=require('node:os');
const {need,keys,bound,sha,source,CASE,HASH,APP,PAGE_SHA,SCRIPT_SHA}=require('./guest_ntfy_oracle.cjs');
const {AUTH,EDGE}=require('./guest_ntfy_edge.cjs');
const {launch,fresh}=require('./guest_multi_origin.cjs');
const {read,save,requireEmpty}=require('./guest_ntfy_records.cjs');
const {grant,publishIntent}=require('./guest_ntfy_publish.cjs');
const {runNtfy}=require('./guest_ntfy_phase.cjs');
const {routes}=require('./guest_ntfy_routes.cjs');
const boots=['install','reboot','restore'];
const origins=[AUTH,EDGE,APP,'https://ntfy-native.p0.home.arpa'];
const clock=()=>Math.floor(Date.now()/1000), hash=x=>sha(JSON.stringify(x));
function phaseIntent(p,b,subject,pin) {
    bound(b);need(boots.includes(p) && (p==='install'?pin===null:typeof pin==='string' && HASH.test(pin)) &&
        keys(subject,['subscriber','nonsubscriber']) && Object.values(subject).every(s=>typeof s==='string' &&
            /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(s)) && subject.subscriber!==subject.nonsubscriber,'phase-inputs');
    return {schemaVersion:2,case:CASE,phase:p,...bound(b),readerPageSha256:PAGE_SHA,readerScriptSha256:SCRIPT_SHA,
        subscriberSubject:subject.subscriber,nonsubscriberSubject:subject.nonsubscriber,installOracleSha256:pin};
}
function observation(intent,pin,time) {
    return {schemaVersion:2,phase:intent.phase,intentSha256:hash(intent),observedOracleSha256:pin,observedAt:time,
        subscriber:'shipped-reader-original-event',nonsubscriber:'verified-native-person-topic-403',anonymous:'empty-edge-401'};
}
function same(a,b) {need(JSON.stringify(a)===JSON.stringify(b),'record-mismatch');}
// Verify the bounded lane witnesses, never the guest shutdown/isolation etc.
// Evidence remains reviewable after expiration using the recorded observation
// time. A new boot must separately check that retention has not elapsed *now*.
function check(root,phase,b,subject,pin){
    need(boots.includes(phase),'unknown-phase');
    const held=read(root,'source-oracle.json');
    same(read(root,'ntfy-publish.intent'),publishIntent(b,held.original.message));
    let earlier=0;
    for(const p of boots.slice(0,boots.indexOf(phase)+1)){
        const attempt=phaseIntent(p,b,subject,p==='install'?null:pin);
        same(read(root,p+'.intent.json'),attempt);
        const got=read(root,p+'.witness.json');source(b,held,pin,got.observedAt);
        need(got.observedAt>=earlier && got.observedAt<=clock()+60,'observation-time');earlier=got.observedAt;
        same(got,observation(attempt,pin,got.observedAt));
    }
    return held;
}
async function journey(browser,input,ask){
    const {phase,root,binding:b,subject,installOracleSha256:pin,nativeCaPem,selectedRoutesJson}=input;
    need(keys(input,['phase','root','binding','subject','installOracleSha256','nativeCaPem','selectedRoutesJson',...(phase==='install'?['publisher']:[])]),'unexpected-inputs');
    const intent=phaseIntent(phase,b,subject,pin);
    routes(selectedRoutesJson,b.readerRouteSha256);
    need(typeof nativeCaPem==='string' && sha(nativeCaPem)===b.nativeCaSha256,'native-authority');
    let held=null;
    if(phase==='install') { grant(input.publisher); need(input.publisher.caPem===nativeCaPem && input.publisher.leafDerSha256===b.nativeLeafSha256,'publisher-authority'); requireEmpty(root); }
    else { held=check(root,boots[boots.indexOf(phase)-1],b,subject,pin); source(b,held,pin,clock()); }
    save(root,phase+'.intent.json',intent); // even issuer sign-ins are not replayed
    const custody={subject,token:r=>ask(r,'personal-token'),password:r=>ask(r,'issuer-password'),otp:r=>ask(r,'otp')};
    const options={phase,binding:b,caPem:nativeCaPem,custody,held,installOracleSha256:pin};
    if(phase==='install') options.install={records:root,grant:input.publisher};
    const w=await runNtfy(browser,options);
    const observed=w.observedOracleSha256, time=clock();
    if(phase==='install') {
        source(b,w.installOracle,observed,time);
        same(read(root,'ntfy-publish.intent'),publishIntent(b,w.installOracle.original.message));
        save(root,'source-oracle.json',w.installOracle);
    } else source(b,held,observed,time);
    save(root,phase+'.witness.json',observation(intent,observed,time));
    check(root,phase,b,subject,observed);
}
const stages=new Set(['ntfy-inputs','ntfy-original-publish','ntfy-original-oracle','ntfy-nonsubscriber-recheck',
    'ntfy-anonymous-history-denial','ntfy-anonymous-context',...['subscriber','nonsubscriber'].flatMap(r=>
        ['context','s256-group','reader','native-self','poll'].map(s=>'ntfy-'+r+'-'+s))]);
async function main(){
    let stage='admission'; const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
    try{
        const [module,elf,mode]=process.argv.slice(2);
        const nics=os.networkInterfaces();
        need(process.argv.length===5 && ['untrusted','journey','identity'].includes(mode) && !process.stdin.isTTY &&
            process.getuid()!==0 && process.getuid()===process.geteuid() && Object.keys(nics).length===1 && nics.lo?.every(ip=>ip.internal) &&
            !['DEBUG','NODE_DEBUG','NODE_OPTIONS','PWDEBUG','SSLKEYLOGFILE','NODE_TLS_REJECT_UNAUTHORIZED'].some(k=>process.env[k]),'private-admission');
        process.umask(0o077);
        const browser=await launch(module,elf,origins);
        try{
            if(mode==='untrusted'){
                stage='untrusted';
                for(const origin of origins)await fresh(browser,origins,AUTH,(u,m)=>u.href===origin+'/' && m==='GET',async page=>{
                    let rejected=false;try{await page.goto(origin+'/');}catch(e){rejected=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID');}
                    need(rejected,'untrusted');
                });
            }else{
                stage=mode==='identity'?'ntfy-identity':'journey';
                const input=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
                const recv=async()=>{const {done,value}=await input.next();need(!done && Buffer.byteLength(value)<=98304,'input-limit');return JSON.parse(value);};
                const configuration=await recv();
                const request=async(role,op,detail={})=>{
                    send({role,op,...detail});const response=await recv();need(keys(response,['value']) && typeof response.value==='string','custody');return response.value;
                };
                if(mode==='identity')send(await require('./guest_ntfy_identity.cjs').witness(browser,configuration,(op,detail)=>request(configuration.role,op,detail)));
                else await journey(browser,configuration,request);
            }
        }finally{await browser.close();}
        if(mode!=='identity')send({status:mode==='untrusted'?'untrusted-refused':'phase-witness-written'});
    }catch(err){send({failureStage:stages.has(err.message)?err.message:stage});process.exitCode=1;}
    finally{process.stdin.destroy();}
}
if(require.main===module)void main();
module.exports={journey,phaseIntent,observation,check};

'use strict';
// Private stdin/stdout of guest_https_relay.driver; never print a page, URL or secret.
const {launch,fresh,need}=require('./guest_multi_origin.cjs');
const {origins,runErp}=require('./guest_erpnext_phase.cjs');
async function main(){
  const [modulePath,binary,mode]=process.argv.slice(2);need(['untrusted','journey'].includes(mode));
  const browser=await launch(modulePath,binary,origins);
  const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const receive=async()=>{const r=await lines.next();need(!r.done&&r.value.length<=16384);return JSON.parse(r.value);};
  const emit=p=>process.stdout.write(JSON.stringify(p)+'\n');
  try{
    if(mode==='untrusted'){
      for(const origin of origins){const url=origin+'/';let refused=false;
        await fresh(browser,[origin],origins[0],(u,m)=>u.href===url&&m==='GET',async page=>{try{await page.goto(url);}catch(e){refused=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID');}});need(refused);
      }emit({untrusted:origins});return;
    }
    const {phase,projection,setupCreated,original}=await receive();
    const grant=async(role,action,seed)=>{emit({role,action,...(seed?{seed}:{})});const {value}=await receive();return value;};
    const journal=phase==='install'?async name=>{emit({saveCustomer:name});const msg=await receive();need(msg.armed===true);}:null;
    const oracle=await runErp({browser,phase,projection,setupCreated,original,grant,journal});emit({oracle});
  }finally{await browser.close();}
}
if(require.main===module)main().then(()=>process.exit(0),()=>process.exit(1));

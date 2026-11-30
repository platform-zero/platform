'use strict';
// Child of the pinned host relay. `admit` is also used before any browser,
// site provisioning or credential release. No URL/session/command options.
const fs=require('node:fs'), path=require('node:path');
const C=require('./guest_seafile_contract.cjs'), O=require('./guest_onlyoffice_contract.cjs');
const {admit,runOffice}=require('./guest_onlyoffice_phase.cjs');
const {heldByTransport}=require('./guest_onlyoffice_session.cjs');
const {need,launch,fresh}=require('./guest_multi_origin.cjs');
const origins=[C.FILES,C.EDGE,C.AUTH,O.OFFICE];
const held='Office child not admitted; no attributed pre-forward socket';
function protocol(){
  let buf=Buffer.alloc(0);
  return {receive(){
    let i;while((i=buf.indexOf(10))<0){const next=Buffer.alloc(4096), n=fs.readSync(0,next);need(n>0 && buf.length+n<=73728);buf=Buffer.concat([buf,next.subarray(0,n)]);}
    const data=buf.subarray(0,i);buf=buf.subarray(i+1);return JSON.parse(data.toString('utf8'));
  },send(value){const raw=Buffer.from(JSON.stringify(value)+'\n');need(raw.length<=8192);let n=0;while(n<raw.length){const wrote=fs.writeSync(1,raw,n,raw.length-n);need(wrote>0);n+=wrote;}}};
}
function unpack(p){
  need(C.keys(p,['phase','site','actors','policyPin','bundlePin','policy','source','sourcePin','installRecords']));
  const {policy,source,...rest}=p;
  need(policy===null || (typeof policy==='string' && policy.length<=65536 && Buffer.from(policy,'base64').toString('base64')===policy));
  need(source===null || (typeof source==='string' && source.length<=2048 && /^[\x20-\x7e\n]+$/.test(source)));
  return {...rest,policyBytes:policy===null?null:Buffer.from(policy,'base64'),sourceBytes:source===null?null:Buffer.from(source,'ascii')};
}
async function main(argv){
  // Frozen runner source is allowed to report a missing prerequisite, never to
  // infer reviewed pre-connect attribution from a changed origin allow-list.
  if(argv.length===1 && argv[0]==='limits'){
    need(heldByTransport());process.stdout.write(held+'\n');return 78;
  }
  const inspect=argv.length===1 && argv[0]==='admit';
  if(!inspect){need(argv.length===3 && ['journey','untrusted'].includes(argv[2]) && process.getuid()!==0 &&
    fs.readFileSync('/proc/net/dev','utf8').trim().split('\n').slice(2).map(s=>s.split(':')[0].trim()).join(',')==='lo' &&
    [0,1].every(fd=>fs.fstatSync(fd).isFIFO() || fs.fstatSync(fd).isSocket()) &&
    argv.slice(0,2).every(p=>path.isAbsolute(p) && fs.realpathSync(p)===p) && path.basename(argv[0])==='playwright');}
  const io=protocol();
  if(argv[2]==='untrusted'){
    const b=await launch(argv[0],argv[1],origins);try{for(const o of origins)await fresh(b,[o],o,(u,m)=>u.href===o+'/' && m==='GET',async page=>{
      let refused=false;try{await page.goto(o+'/');}catch(e){refused=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID');}need(refused);
    });}finally{await b.close();}io.send({untrusted:'four-private-origins'});return 0;
  }
  const input=unpack(io.receive());admit(input);
  if(heldByTransport()){process.stderr.write(held+'\n');return 78;}
  need(!inspect);
  const browser=await launch(argv[0],argv[1],origins);let result;
  try {result=await runOffice({...input,browser,pipe:io});} finally {await browser.close();}
  io.send(input.phase==='install'?{source:result.toString('ascii')}:{sourcePin:result});return 0;
}
if(require.main===module) main(process.argv.slice(2)).then(code=>{process.exitCode=code;}).catch(()=>{process.stderr.write('Office input or journey refused\n');process.exitCode=1;});

'use strict';
// A dependent of the SAME authenticated Hub phase, not another browser or spawner.
// This code has no Playwright, kernel, login, URL navigation or command interface.
const fs = require('node:fs');
const path = require('node:path');
const rec = require('./guest_jupyterhub_record.cjs');
const {need} = require('./guest_multi_origin.cjs');
const hex = v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const keys = (o,ks)=>o && Object.keys(o).sort().join()===ks.split(' ').sort().join();
const c = fs.constants;

// Root is exclusively the existing v2 host-case directory, not a guest mount.
function input(dir,name) {
  const fd = fs.openSync(`/proc/self/fd/${dir}/${name}`,c.O_RDONLY|c.O_NOFOLLOW|c.O_NONBLOCK);
  try {
    const st = fs.fstatSync(fd); need(st.isFile() && st.uid===process.getuid() && (st.mode&0o7777)===0o600 &&
      st.nlink===1 && st.size>0 && st.size<=16384);
    const buf=Buffer.alloc(st.size+1); let n=0;
    while(n<buf.length){const k=fs.readSync(fd,buf,n,buf.length-n,null);if(!k)break;n+=k;}
    need(n===st.size); const raw=buf.subarray(0,n);
    return [JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw)),rec.digest(raw)];
  } finally {fs.closeSync(fd);}
}
function output(dir,name,value) {
  const raw=Buffer.from(JSON.stringify(value)+'\n');need(raw.length<=16384);
  const fd=fs.openSync(`/proc/self/fd/${dir}/${name}`,c.O_WRONLY|c.O_CREAT|c.O_EXCL|c.O_NOFOLLOW,0o600);
  try {fs.writeFileSync(fd,raw); fs.fsyncSync(fd);} finally {fs.closeSync(fd);}
  fs.fsyncSync(dir);return rec.digest(raw);
}
// Open before Hub's first durable intent, bind recovery to the off-target INSTALL
// result. Do not take a target-supplied oracle even if it is self-consistent.
function attach(packet,dirPath,{binding,original,recordPin},launchPin) {
  const {phase,site,subjects}=packet, people=binding(site,subjects);
  need(['install','reboot','restore'].includes(phase) && path.isAbsolute(dirPath) && fs.realpathSync(dirPath)===dirPath);
  const dir=fs.openSync(dirPath,c.O_DIRECTORY|c.O_NOFOLLOW|c.O_RDONLY);
  try {
    const st=fs.fstatSync(dir); need(st.uid===process.getuid() && (st.mode&0o7777)===0o700);
    const [launch,lp]=input(dir,`notebook-${phase}-launch.json`);
    const [r,pin]=input(dir,`notebook-${phase}-input.json`);
    need(hex(launchPin) && launchPin===lp && hex(launch.tlsSha256) && keys(launch,'phase site people tlsSha256 inputSha256 phaseIntentSha256 caseIntentSha256') &&
      launch.phase===phase && launch.site===site && launch.people===people && launch.inputSha256===pin &&
      launch.phaseIntentSha256===r.phaseIntentSha256 && launch.caseIntentSha256===r.caseIntentSha256);
    const [intent,phasePin]=input(dir,(phase==='install'?'first-use':phase)+'-intent.json');
    const [claim,casePin]=input(dir,'case-intent.json');
    need(keys(r,'phase case invocationId phaseIntentSha256 caseIntentSha256 site source sourcePin installResultSha256') &&
      r.case===claim.case && claim.case==='jupyterhub--workflow--web--browser' && claim.origin===rec.origin+'/' &&
      claim.mode==='scoped-appliance-browser' && r.invocationId===claim.invocationId && r.invocationId===intent.invocationId &&
      r.phase===phase && intent.phase===(phase==='install'?'first-use':phase) && r.phaseIntentSha256===phasePin &&
      r.caseIntentSha256===casePin && intent.caseIntentSha256===casePin);
    if(phase==='install')need(r.installResultSha256===null && r.site===null && r.source===null && r.sourcePin===null);
    else {
      const [install,installPin]=input(dir,'install-result.json'), [saved,savedPin]=input(dir,'notebook-install-readback.json');
      need(installPin===intent.installResultSha256 && installPin===r.installResultSha256 && r.site===site &&
        install.case===claim.case && install.invocationId===claim.invocationId && install.phase==='INSTALL' &&
        install.siteOracleSha256===site && saved.site===site && install.notebookReadbackSha256===savedPin &&
        install.originalHubRecordPin===r.sourcePin && saved.sourcePin===r.sourcePin && recordPin(saved.source)===r.sourcePin);
    }
    original(phase,r.sourcePin,r.source,people);
    // Hub-only deployments may ordinarily pass their own held source. If both are
    // present they MUST agree; only the gate-selected copy is used by Hub below.
    if(packet.source!=null || packet.sourcePin!=null){original(phase,packet.sourcePin,packet.source,people);need(packet.sourcePin===r.sourcePin);}
    let document=null; const denials=[];
    return {source:r.source,sourcePin:r.sourcePin,close:()=>fs.closeSync(dir),
      owner(observed,nativeSha256){need(document===null && hex(nativeSha256)); document={...observed,nativeSha256};},
      foreign(observed){need(document && denials.length<2 && observed.role===['bob','outsider'][denials.length]);denials.push(observed);},
      finish(oracle){
        const sourcePin=recordPin(oracle);original('restore',sourcePin,oracle,people);
        need((phase==='install' || sourcePin===r.sourcePin) && document?.url===rec.paths(oracle.name).tree &&
          document.name===oracle.name && document.id===oracle.id && document.count===oracle.count &&
          document.source===rec.code && document.output==='55' && document.nativeSha256===oracle.hash &&
          denials.length===2 && denials.every(d=>d.target===document.url && d.status===403));
        return output(dir,`notebook-${phase}-readback.json`,{phase,site,requestSha256:pin,source:oracle,sourcePin,document,denials});
      }};
  } catch(e){fs.closeSync(dir);throw e;}
}
// Entry on the Hub driver's PRIVATE host channel. No CLI, arbitrary URLs,
// providers from a request, or path handoffs. The parent already owns this
// single Hub io (including browser, trust, original actors and target mounts).
async function managedDriver(packet,io,runPhase) {
  const chunks=[]; let size=0;
  for await(const chunk of process.stdin.iterator({destroyOnReturn:false})) {
    size+=chunk.length;need(size<=256);chunks.push(chunk);
    if(chunk.includes(10))break;
  }
  const line=Buffer.concat(chunks);need(line.indexOf(10)===line.length-1 && line.length>1);
  const msg=JSON.parse(line.toString('ascii'));
  need(keys(msg,'phase launchSha256') && msg.phase===packet.phase && hex(msg.launchSha256));
  const {oracle,readbackSha256}=await runPhase(packet,io,msg.launchSha256);
  need(hex(readbackSha256));process.stdout.write(JSON.stringify({launchSha256:msg.launchSha256,readbackSha256})+'\n');
  return oracle; // Keep the original Hub producer's public phase interface.
}
module.exports={attach,managedDriver};

'use strict';
// Host-internal v2 phase body, not a CLI/admission path. actorSessions owns fresh
// gateway/native sign-in + per-hop transport. Readback uses independent,
// fixed Files GETs, not an edit ACK or a caller-supplied success predicate.
const {spawnSync}=require('node:child_process'), {randomBytes}=require('node:crypto'), path=require('node:path');
const {need}=require('./guest_multi_origin.cjs');
const C=require('./guest_seafile_contract.cjs'), {account}=require('./guest_seafile_ui.cjs');
const O=require('./guest_onlyoffice_contract.cjs'), ui=require('./guest_onlyoffice_ui.cjs');
const reader=require('./guest_onlyoffice_read.cjs'), sessions=require('./guest_onlyoffice_session.cjs');
const sourceText='Original synthetic private Office document.';
function codec(op,input) {
  need(['seed','paragraphs'].includes(op) && Buffer.isBuffer(input) && input.length<=1048576);
  const r=spawnSync('/usr/bin/python3',['-IB',path.join(__dirname,'guest_onlyoffice_docx.py'),op],
    {input,env:{},timeout:5000,maxBuffer:1048576,stdio:['pipe','pipe','ignore']});
  need(!r.error && r.status===0);return r.stdout;
}
function original(bytes,pin,binding) {
  need(Buffer.isBuffer(bytes) && bytes.length>0 && bytes.length<2048 && C.hex(pin) && O.digest(bytes)===pin);
  const o=JSON.parse(bytes.toString('ascii'));
  need(C.keys(o,['binding','repo','fileUuid','sha256','authorText','editorText']) && Buffer.from(JSON.stringify(o)+'\n').equals(bytes) &&
    o.binding===binding && C.uuid(o.repo) && C.uuid(o.fileUuid) && C.hex(o.sha256) &&
    /^Author review [a-f0-9]{32}$/.test(o.authorText) && /^Editor review [a-f0-9]{32}$/.test(o.editorText));return o;
}
async function saved(read,repo,fileUuid,paragraphs,before,poll) {
  for (let i=0;i<(poll?25:1);i++) {
    const o=await read(repo,O.FILE);
    need(C.keys(o,['repo','name','fileUuid','bytes']) && o.repo===repo && o.name===O.FILE && C.uuid(o.fileUuid) &&
      (!fileUuid || fileUuid===o.fileUuid) && Buffer.isBuffer(o.bytes) && o.bytes.length>0 && o.bytes.length<=1048576);
    const sha256=O.digest(o.bytes);
    if (sha256!==before && codec('paragraphs',o.bytes).toString('ascii')===paragraphs.join('\n')) return {fileUuid:o.fileUuid,sha256};
    if (i+1<25 && poll) await new Promise(r=>setTimeout(r,2000));
  }
  throw Error('Office original callback not witnessed');
}
async function profile(p,role,actor) {
  // Same context as native Seahub; never copy gateway headers into the app.
  const r=await p.goto(C.SESSION,{waitUntil:'commit'});need(r && r.url()===C.SESSION && p.url()===C.SESSION &&
    !r.request().redirectedFrom() && r.request().isNavigationRequest() && r.request().method()==='GET' &&
    !r.fromServiceWorker() && !await r.headerValue('location') && r.frame()===p.mainFrame());
  const h={};for(const k of ['user','preferred-username','email','groups']) h[k]=await r.headerValues('x-auth-request-'+k);
  need(r.status()===202 && Object.values(h).every(v=>v.length===1) && h.user[0]===actor.subject &&
    h['preferred-username'][0]===actor.login && h.email[0]===actor.email &&
    h.groups[0].split(',').map(g=>g.trim()).sort().join(',')===(role==='author'?'operators,users':'files-web'));
  await account(p,actor);
}
function admit({phase,site,actors,policyBytes,policyPin,bundlePin,sourceBytes,sourcePin,installRecords}) {
  const install=phase==='install',binding=O.siteBinding(phase,site,actors,policyBytes,policyPin,bundlePin);
  need(install ? sourceBytes===null && sourcePin===null && typeof installRecords==='string' :
    ['reboot','restore'].includes(phase) && installRecords==null);
  return {install,binding,prior:install?null:original(sourceBytes,sourcePin,binding)};
}
async function phaseBody(input) {
  const {phase,actors,sourcePin,installRecords,browser,pipe}=input;
  const {install,binding,prior}=admit(input);
  const withActor=sessions.actorSessions({browser,actors,pipe});
  const seen=new WeakSet();
  let repo=prior?.repo,fileUuid=prior?.fileUuid,finalHash=prior?.sha256;
  const markers=install?['Author review '+randomBytes(16).toString('hex'),'Editor review '+randomBytes(16).toString('hex')]:[prior.authorText,prior.editorText];
  const paragraphs=[sourceText,...markers];const j=install?O.journal(installRecords,phase,binding):null;
  async function session(role,action,fn) {
    const fileGate=O.fileGate(phase,role,action,repo,actors.editor.email);
    const boundary=['author-edit','editor-edit','observe'].includes(action)?O.editorBoundary(repo,phase,role,action):null;
    const readGate=action==='saved' && role==='author'?reader.readGate(repo):null;
    let entered=false,completed=false,result,ctx;
    try {
      await withActor({phase,role,action,repo,fileGate,boundary,readGate},async page=>{
        need(!entered);entered=true;ctx=page.context();need(!seen.has(ctx) && ctx.pages().length===1 && ctx.pages()[0]===page);
        seen.add(ctx);await profile(page,role,actors[role]);
        const spend=label=>{need(j && action===label);j.spend(label);(boundary || fileGate).arm(label);};
        result=await fn(page,spend,boundary,fileGate,readGate);completed=true;
      });
      need(completed && !ctx.browser().contexts().includes(ctx));fileGate.done();readGate?.done();return result;
    } finally {boundary?.close();}
  }
  const snapshot=(text,before,poll=false)=>session('author','saved',(p,s,b,f,g)=>
    saved(reader.pageReader(p,g),repo,fileUuid,text,before,poll));
  try {
    if(install) {
      for(const role of ['editor','outsider']) await session(role,'profile',async()=>{});
      const seed=codec('seed',Buffer.alloc(0));
      repo=await session('author','create',(p,s)=>ui.create(p,actors.author,s));need(C.uuid(repo));
      await session('author','upload',(p,s,_,g)=>ui.upload(p,repo,seed,s,g));
      const base=await snapshot([sourceText],null);need(base.sha256===O.digest(seed));fileUuid=base.fileUuid;
      await session('author','author-edit',(p,s,b)=>ui.edit(p,repo,false,markers[0],s,b));
      const one=await snapshot(paragraphs.slice(0,2),base.sha256,true);
      await session('author','grant-editor',(p,s)=>ui.changeShare(p,repo,actors.editor,true,s));
      await session('editor','editor-edit',(p,s,b)=>ui.edit(p,repo,true,markers[1],s,b));
      finalHash=(await snapshot(paragraphs,one.sha256,true)).sha256;
      await session('author','revoke-editor',(p,s)=>ui.changeShare(p,repo,actors.editor,false,s));j.complete();
    }
    need((await snapshot(paragraphs,null)).sha256===finalHash);
    await session('author','observe',async(p,s,b)=>{await ui.aclPanel(p,repo,actors.editor,false);await ui.findSaved(p,repo,markers,b);});
    for(const role of ['editor','outsider']) await session(role,'denied',p=>ui.denied(p,repo,actors[role],markers));
    await sessions.anonymous(browser,repo,markers);
    need((await snapshot(paragraphs,null)).sha256===finalHash);
    // Never mint a replacement oracle on recovery.
    if (!install) return sourcePin;
    // Private oracle for the existing outer phase owner to seal. Not a receipt.
    return Buffer.from(JSON.stringify({binding,repo,fileUuid,sha256:finalHash,authorText:markers[0],editorText:markers[1]})+'\n');
  } finally {j?.close();}
}
async function runOffice(input) {
  try { return await phaseBody(input); }
  catch (_) { throw Error('Office phase refused; preserve original intent'); } // no private Playwright URLs or responses
}
module.exports={original,codec,saved,admit,runOffice};

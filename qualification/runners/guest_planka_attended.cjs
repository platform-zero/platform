'use strict';
// Trusted local operator mailbox. No HTTP endpoint, callback URL, password on argv,
// automatic agreement, signing function or re-open/retry of an uncertain ceremony.
const fs=require('node:fs'), path=require('node:path'), crypto=require('node:crypto');
const {ORIGIN,need,exact,id,pin,hash,casePin,fromPolicy,manualInstall,slot,termsMessage,verifySignature}=require('./guest_planka_custody.cjs');
function directory(dir){const s=fs.lstatSync(dir);need(path.isAbsolute(dir) && fs.realpathSync(dir)===dir && s.isDirectory() && s.uid===process.getuid() && (s.mode&0o7777)===0o700,'unsafe manual mailbox');}
function file(dir,leaf,write){directory(dir);need(/^[a-z-]+\.(json|native)$/.test(leaf) || ['original.policy','install.request.json'].includes(leaf),'foreign custody slot');
 const c=fs.constants,d=fs.openSync(dir,c.O_RDONLY|c.O_DIRECTORY|c.O_NOFOLLOW);
 try{const fd=fs.openSync(`/proc/self/fd/${d}/${leaf}`,c.O_NOFOLLOW|c.O_NONBLOCK|(write===undefined?c.O_RDONLY:c.O_CREAT|c.O_EXCL|c.O_WRONLY),0o600);
 try{const s=fs.fstatSync(fd);need(s.isFile() && s.uid===process.getuid() && (s.mode&0o7777)===0o600 && s.nlink===1,'unsafe custody file');
 if(write!==undefined){need(Buffer.byteLength(write)<=8192,'oversize request');fs.writeFileSync(fd,write);fs.fsyncSync(fd);fs.fsyncSync(d);return;}
 const max=leaf==='original.policy'?49152:8192;need(s.size>0 && s.size<=max,'oversize response');const buf=Buffer.alloc(max+1);const n=fs.readSync(fd,buf);need(n===s.size,'unstable response');return new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,n));
 }finally{fs.closeSync(fd);}}finally{fs.closeSync(d);}}
function canonical(x){return JSON.stringify(x,(_k,v)=>v && typeof v==='object' && !Array.isArray(v)?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0)):v);}
const answerMessage=(q,result)=>JSON.stringify(['planka-attended-response-1',q.casePin,q.action,q.role,q.nonce,hash(canonical(result))]);
function verifyAnswer(b,q,a){need(exact(a,['nonce','result','signature']) && a.nonce===q.nonce && /^[0-9a-f]{128}$/.test(a.signature),'missing attended response');
 const key=crypto.createPublicKey({key:Buffer.from('302a300506032b6570032100'+b.people[q.role].publicKeyHex,'hex'),format:'der',type:'spki'});
 need(crypto.verify(null,Buffer.from(answerMessage(q,a.result)),key,Buffer.from(a.signature,'hex')),'wrong attended signer');return a.result;}
// Subscribe before checking. The human atomically renames a completed single-link file
// into the requested slot. No busy waiting, and no spending another action on timeout.
async function awaitReply(dir,name){return new Promise((resolve,reject)=>{
 let watcher,timer,settled=false;const close=()=>{settled=true;watcher?.close();clearTimeout(timer);};
 const ready=name+'.ready';
 const read=()=>{if(settled)return;try{directory(path.join(dir,ready));const a=JSON.parse(file(dir,name));close();resolve(a);}catch(e){if(e.code==='ENOENT')return;close();reject(Error('invalid manual delivery'));}};
 watcher=fs.watch(dir,(_event,n)=>{if(n===ready)read();});watcher.on('error',()=>{close();reject(Error('manual handoff stopped'));});
 timer=setTimeout(()=>{close();reject(Error('missing human decision'));},180000);read();});}
function nativePassword(dir,role,commitment,b){need(['editor','nonmember'].includes(role) && pin(commitment),'foreign native principal');
 const s=file(dir,role+'.native');need(/^[0-9a-f]{64}$/.test(s) && hash(casePin(b)+'\n'+role+'\n'+s)===commitment,'changed private native credential');return s;}
async function attendedInstall(args){const {root,binding,policy}=args,b=fromPolicy(binding,policy),dir=path.join(root,'attended');
 need(args.phase==='install','no recovery handoff');directory(root);fs.mkdirSync(dir,{mode:0o700});directory(dir);
 const users={},commitments={};let projectId,boardId,boardSignature;
 return manualInstall({...args,perform:async action=>{
   const role=action.endsWith('-terms')?action.split('-')[0]:'setup';
   const q={protocol:'planka-attended-1',origin:ORIGIN,action,role,login:b.people[role].login,casePin:casePin(b),noticeSha256:b.noticeSha256,nonce:crypto.randomBytes(32).toString('hex'),
     fixtureTag:'shift-'+hash(b.caseId).slice(0,16),users:{...users},projectId:projectId??null,boardId:boardId??null};
   const response='response-'+action+'.json';need(!fs.existsSync(path.join(dir,response)),'preexisting manual response');
   file(dir,'request-'+action+'.json',canonical(q));const v=verifyAnswer(b,q,await awaitReply(dir,response));
   need(!(exact(v,['decision']) && v.decision==='declined'),'manual action declined');
   if(action.endsWith('-terms')){
     need(exact(v,role==='setup'?['userId','signature']:['userId','signature','passwordCommitment']) && id(v.userId) && (role==='setup'||users[role]===v.userId),'wrong terms principal');
     if(role!=='setup'){nativePassword(dir,role,v.passwordCommitment,b);commitments[role]=v.passwordCommitment;}
     users[role]=v.userId;return {userId:v.userId,signature:v.signature};
   }
   if(['create-editor','create-nonmember'].includes(action)){need(exact(v,['userId']) && id(v.userId) && !Object.values(users).includes(v.userId),'wrong new person');users[action.slice(7)]=v.userId;}
   else if(action==='create-private-project'){need(exact(v,['projectId','type']) && id(v.projectId) && v.type==='private','not private project');projectId=v.projectId;}
   else if(action==='create-board'){need(exact(v,['boardId','projectId']) && id(v.boardId) && v.projectId===projectId,'wrong new board');boardId=v.boardId;}
   else {need(action==='grant-board-editor' && exact(v,['boardId','userId','role','boardSignature']) && v.boardId===boardId && v.userId===users.editor && v.role==='editor','foreign grant');boardSignature=v.boardSignature;}
 },finish:()=>{
   need(exact(commitments,['editor','nonmember']),'missing ordinary credentials');return {fixture:{users,projectId,boardId},boardSignature};
 }});
}
// Recheck the original actor's *signed*, case-bound password commitment on EVERY use.
function passwordReader(root,b){
 const dir=path.join(root,'attended'),commitments={};
 for(const role of ['editor','nonmember']){
   const action=role+'-terms',q=JSON.parse(file(dir,'request-'+action+'.json'));
   need(q.casePin===casePin(b) && q.action===action && q.role===role && pin(q.nonce),'foreign manual request');
   const v=verifyAnswer(b,q,JSON.parse(file(dir,'response-'+action+'.json')));
   need(pin(v.passwordCommitment),'missing original delivery');commitments[role]=v.passwordCommitment;
 }
 const reader=role=>nativePassword(dir,role,commitments[role],b);
 reader.pin=hash(canonical(commitments));return reader;
}
// Private recorder: no signing, login, native writes or ability to choose a URL.
// Receives ONE already-signed answer on a private stdin pipe (never argv or TTY).
// The ready directory publishes a fully fsynced response after the exclusive secret slot.
function deliver(root,action,packet){
 need(['setup-terms','create-editor','create-nonmember','create-private-project','create-board','grant-board-editor','editor-terms','nonmember-terms'].includes(action),'unknown handoff');
 need(path.basename(root)==='planka' && path.basename(path.dirname(root))==='vm','not a case root');
 const dir=path.join(root,'attended'),vm=path.dirname(root),outer=path.dirname(vm);
 const c=JSON.parse(file(outer,'case-intent.json')),req=JSON.parse(file(root,'install.request.json'));
 need(c.case==='planka--workflow--web--browser' && req.phase==='install' && c.invocationId===req.caseId && c.policySha256===req.policySha256 &&
   !['install-result.json','stopped.json','reboot-intent.json','restore-intent.json'].some(n=>fs.existsSync(path.join(outer,n))) &&
   !fs.existsSync(path.join(root,'planka-install-manual-complete.intent')),'manual window closed');
 const b=fromPolicy({service:c.case,caseId:req.caseId,siteSha256:hash(file(vm,'site-custody.json')),policySha256:req.policySha256},Buffer.from(file(root,'original.policy')));
 slot(root,'install',action,casePin(b),true);
 const q=JSON.parse(file(dir,'request-'+action+'.json')),role=action.endsWith('-terms')?action.split('-')[0]:'setup';
 need(q.casePin===casePin(b) && q.role===role && q.action===action && q.origin===ORIGIN && pin(q.nonce),'foreign challenge');
 const result=verifyAnswer(b,q,packet.answer),declined=exact(result,['decision']) && result.decision==='declined';
 const secret=role!=='setup' && !declined;need(exact(packet,secret?['answer','password']:['answer']),'foreign delivery fields');
 if(action.endsWith('-terms') && !declined){
   need(id(result.userId) && (role==='setup' || result.userId===q.users[role]),'wrong native identity');
   verifySignature(b,role,termsMessage(b,role,result.userId),result.signature);
 }
 if(secret)need(typeof packet.password==='string' && pin(packet.password) && result.passwordCommitment===hash(q.casePin+'\n'+role+'\n'+packet.password),'wrong credential commitment');
 const name='response-'+action+'.json';file(dir,'delivery-'+action+'.json',q.nonce);
 if(secret)file(dir,role+'.native',packet.password);
 file(dir,name,canonical(packet.answer));fs.mkdirSync(path.join(dir,name+'.ready'),{mode:0o700});
 const fd=fs.openSync(dir,fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
if(require.main===module)(async()=>{
 process.umask(0o077);need(process.argv.length===4 && fs.fstatSync(0).isFIFO(),'private recorder pipe required');
 let n=0;const parts=[];for await(const p of process.stdin){need((n+=p.length)<=8192,'oversize delivery');parts.push(p);}
 deliver(process.argv[2],process.argv[3],JSON.parse(Buffer.concat(parts)));
})().catch(()=>{process.stderr.write('Manual Planka delivery refused. Do not reissue.\n');process.exitCode=1;});
module.exports={attendedInstall,passwordReader,answerMessage,canonical,deliver};

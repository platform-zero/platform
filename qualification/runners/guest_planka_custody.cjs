'use strict';
// Internal v2 callback helpers. No CLI, credential generator, signing key, or agreement writer.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const ORIGIN = 'https://planka.p0.home.arpa';
const roles = ['setup', 'editor', 'nonmember'];
const phases = ['install', 'reboot', 'restore'];
function need(ok, label) { if (!ok) throw Error('planka: ' + label); }
const pin = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const id = v => typeof v === 'string' && /^[1-9][0-9]{0,19}$/.test(v);
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const exact = (o, keys) => o && typeof o==='object' && !Array.isArray(o) && Object.keys(o).length===keys.length && keys.every(k=>Object.hasOwn(o,k));

// Decode ONLY the bytes pinned by the existing lifecycle's policy commitment. PLANKA1 names
// humans and their independently supplied verification keys; it grants no Planka rights.
function fromPolicy(outer,raw){
  need(outer.service==='planka--workflow--web--browser' && Buffer.isBuffer(raw) && raw.length<=49152 && hash(raw)===outer.policySha256,'wrong original policy');
  const lines=new TextDecoder('utf-8',{fatal:true}).decode(raw).split('\n');
  const field=k=>{const s=lines.shift();need(typeof s==='string' && s.startsWith(k+'='),'policy shape');return s.slice(k.length+1);};
  need(lines.shift()==='P0-COMMISSION-PLANKA1','no Planka manual opt-in');const owner=field('owner-login'),setup=field('owner-email');
  need(field('qbittorrent')==='accept-notice','wrong disposable policy');const editor=field('planka-editor'),nonmember=field('planka-nonmember');
  need(new Set([owner,editor,nonmember]).size===3,'duplicate roster');
  const people={};for(const [r,login] of [['setup',setup],['editor',editor],['nonmember',nonmember]])people[r]={login,publicKeyHex:field('planka-'+r+'-public-key')};
  const notice=lines.join('\n');need(notice.trim() && !/^(?:P0-COMMISSION-|(?:wiki-|seafile-|planka-|owner-mail=|qbittorrent=|owner-login=|owner-email=))/m.test(notice) && !/[\x00-\x09\x0b-\x1f\x7f<>]/.test(notice),'wrong commissioned notice');
  const b={service:outer.service,caseId:outer.caseId,siteSha256:outer.siteSha256,policySha256:outer.policySha256,
    optIn:'fresh-manual-roster',noticeSha256:hash(notice),people};peopleOf(b);return b;
}
// b comes from the outer fresh-site case/policy + separately registered *public* actor keys,
// never from a receipt. Actors sign AFTER their individual decision in the stock native UI.
// No session is granted by a signature. Native /terms, /users/me and membership are checked too.
function peopleOf(b) {
  need(b.service === 'planka--workflow--web--browser' && b.optIn === 'fresh-manual-roster' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(b.caseId) &&
    [b.siteSha256,b.policySha256,b.noticeSha256].every(pin) && exact(b.people, roles), 'unbound case');
  const people = roles.map(k => {
    const p = b.people[k];
    need(exact(p,['login','publicKeyHex']) && (k === 'setup' ? /^[a-z0-9.-]{1,64}@[a-z0-9.-]{1,63}$/.test(p.login) :
      /^[a-z][a-z0-9]{2,23}$/.test(p.login)) && pin(p.publicKeyHex), 'unbound person');
    return [k,p.login,p.publicKeyHex];
  });
  for (const i of [1,2]) need(new Set(people.map(row=>row[i])).size === 3, 'aliased actors');
  return people;
}
function termsMessage(b,role,userId) {
  need(roles.includes(role) && id(userId),'unbound person');
  return JSON.stringify(['planka-native-manual-terms-v1','install',ORIGIN,casePin(b),b.noticeSha256,role,
    b.people[role].login,userId,'personally accepted in native UI']);
}
function boardMessage(b, fixture) {
  need(exact(fixture, ['projectId','boardId','users']) &&
    id(fixture.projectId) && id(fixture.boardId) && exact(fixture.users,roles) &&
    Object.values(fixture.users).every(id) && new Set(Object.values(fixture.users)).size===3, 'unbound board');
  const people=peopleOf(b).map(row=>[...row,fixture.users[row[0]]]);
  return JSON.stringify(['planka-manual-private-board-v1',casePin(b),fixture.projectId,fixture.boardId,people,
    'editor is a board editor; nonmember has no project or board grant']);
}
function verifySignature(b,role,msg,signature) {
    need(typeof signature === 'string' && /^[a-f0-9]{128}$/.test(signature), 'missing manual receipt');
    const key = crypto.createPublicKey({key:Buffer.from('302a300506032b6570032100'+b.people[role].publicKeyHex,'hex'),
      format:'der',type:'spki'});
    need(crypto.verify(null,Buffer.from(msg),key,Buffer.from(signature,'hex')), 'wrong manual receipt');
    return hash(msg+'\n'+signature);
}
function verifyDecisions(b,fixture,decisions,boardSignature) {
  need(exact(decisions,roles),'each person must decide manually');
  const pins=[verifySignature(b,'setup',boardMessage(b,fixture),boardSignature),...roles.map(role=>
    verifySignature(b,role,termsMessage(b,role,fixture.users[role]),decisions[role]))];
  return hash(pins.join('\n'));
}

// V2 owns the same private, non-resumable case directory through all three phases.
// Before handing the site to people for manual native setup, the custodian spends these
// install-only intents. No API to finish an interrupted write or to create users/accept terms.
const manualSteps = ['setup-terms','create-editor','create-nonmember','create-private-project','create-board',
  'grant-board-editor','editor-terms','nonmember-terms'];
const writes = ['create-todo','create-done','create-card','describe','comment','move'];
function slot(root, phase, action, binding, check=false) {
  need(phases.includes(phase) && (['phase','editor-login','nonmember-login'].includes(action) ||
    phase === 'install' && ['manual-start','manual-complete',...manualSteps,...writes].includes(action)), 'phase action refused');
  need(fs.realpathSync(root) === root && path.isAbsolute(root) && pin(binding), 'invalid custody directory');
  const c = fs.constants, dir = fs.openSync(root,c.O_DIRECTORY|c.O_NOFOLLOW|c.O_RDONLY);
  try {
    const s=fs.fstatSync(dir); need(s.uid===process.getuid() && (s.mode & 0o7777)===0o700,'unsafe custody directory');
    const name=`/proc/self/fd/${dir}/planka-${phase}-${action}.intent`, bytes=`planka-v1\n${binding}\n${phase}\n${action}\n`;
    const fd=fs.openSync(name,c.O_NOFOLLOW|c.O_NONBLOCK|(check?c.O_RDONLY:c.O_WRONLY|c.O_CREAT|c.O_EXCL),0o600);
    try {
      const f=fs.fstatSync(fd); need(f.isFile() && f.nlink===1 && f.uid===process.getuid() && (f.mode&0o7777)===0o600,'unsafe intent');
      if(check) need(f.size===bytes.length && fs.readFileSync(fd,'utf8')===bytes,'foreign intent');
      else {fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);fs.fsyncSync(dir);}
    } finally {fs.closeSync(fd);}
  } finally {fs.closeSync(dir);}
}
// Only these two fixed slots, under v2's one original 0700 case directory. No
// caller-selected source oracle, resume flag, links or recovery write mode.
function privateRecord(root,name,phase,data) {
  const write=data!==undefined, c=fs.constants;
  need(['manual','oracle'].includes(name) && phases.includes(phase) && (!write || phase==='install') &&
    path.isAbsolute(root) && fs.realpathSync(root)===root,'private record scope');
  const dir=fs.openSync(root,c.O_DIRECTORY|c.O_NOFOLLOW|c.O_RDONLY);
  try {
    const s=fs.fstatSync(dir);need(s.uid===process.getuid() && (s.mode&0o7777)===0o700,'private record directory');
    const f=fs.openSync(`/proc/self/fd/${dir}/planka-install-${name}.json`,c.O_NOFOLLOW|c.O_NONBLOCK|
      (write?c.O_WRONLY|c.O_CREAT|c.O_EXCL:c.O_RDONLY),0o600);
    try {
      const t=fs.fstatSync(f);need(t.isFile() && t.uid===s.uid && (t.mode&0o7777)===0o600 && t.nlink===1 && t.size<=8192,'unsafe private record');
      if(write){need(typeof data==='string' && Buffer.byteLength(data)<=8192,'oversize private record');fs.writeFileSync(f,data);fs.fsyncSync(f);fs.fsyncSync(dir);return hash(data);}
      const bytes=Buffer.alloc(8193), n=fs.readSync(f,bytes);need(n>0 && n===t.size,'changed private record');return bytes.subarray(0,n).toString('utf8');
    } finally {fs.closeSync(f);}
  } finally {fs.closeSync(dir);}
}
function casePin(b) {
  return hash(JSON.stringify([ORIGIN,b.caseId,b.siteSha256,b.policySha256,b.noticeSha256,peopleOf(b)]));
}
// Trusted local interactive custody callback, never a signed-in page or admin password
// supplied to the automated workflow. A refusal, lost acknowledgement or missing receipt
// spends manual-start; there is no resume path. finish() cannot grant a native session.
async function manualInstall({root,binding,policy,phase,perform,finish}) {
  need(phase==='install','not a fresh manual ceremony');const b=fromPolicy(binding,policy);
  const p=casePin(b);slot(root,phase,'manual-start',p);
  const decisions={},users={};
  for(const action of manualSteps){
    slot(root,phase,action,p);const response=await perform(action);
    if(action.endsWith('-terms')){
      const role=action.split('-')[0];need(exact(response,['userId','signature']),'missing individual terms decision');
      verifySignature(b,role,termsMessage(b,role,response.userId),response.signature);
      need(!Object.values(users).includes(response.userId),'aliased native user');
      users[role]=response.userId;decisions[role]=response.signature;
    }
  }
  const {fixture,boardSignature}=await finish();need(roles.every(r=>users[r]===fixture.users[r]),'foreign board handoff');
  const custody=verifyDecisions(b,fixture,decisions,boardSignature);
  privateRecord(root,'manual',phase,JSON.stringify({fixture,decisions,boardSignature}));
  slot(root,phase,'manual-complete',custody);return custody;
}
function requireManual(root,b,custody) {
  const p=casePin(b);for(const step of ['manual-start',...manualSteps])slot(root,'install',step,p,true);
  slot(root,'install','manual-complete',custody,true);
}
module.exports={ORIGIN,need,pin,id,hash,exact,fromPolicy,termsMessage,boardMessage,verifySignature,verifyDecisions,slot,casePin,privateRecord,manualInstall,requireManual};

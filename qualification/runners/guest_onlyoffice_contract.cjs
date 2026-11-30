'use strict';
const fs = require('node:fs'), path = require('node:path');
const {createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const {uuid,hex,keys} = require('./guest_seafile_contract.cjs');
const FILES = 'https://files.p0.home.arpa', OFFICE = 'https://office.p0.home.arpa';
const LIB = 'Office revision exercise', FILE = 'Review.docx';
const actions = ['create','upload','author-edit','grant-editor','editor-edit','revoke-editor'];
const digest = b => createHash('sha256').update(b).digest('hex');
function item(repo) { need(uuid(repo)); return `${FILES}/lib/${repo}/file/${FILE}`; }
function binding(site, actors) {
  need(uuid(site) && keys(actors,['author','editor','outsider']));
  const roster = ['author','editor','outsider'].map(r => {
    const a = actors[r]; need(keys(a,['login','email','subject']) && uuid(a.subject));
    need(r === 'author' ? /^[a-z][a-z0-9]{2,23}$/.test(a.login) && a.email === a.login+'@p0.invalid' :
      a.login === 'office'+r && a.email === a.login+'@p0.home.arpa');
    return [r,a.login,a.email,a.subject];
  });
  for (const i of [1,2,3]) need(new Set(roster.map(a=>a[i])).size === 3);
  return digest(JSON.stringify(['onlyoffice-fresh-doc-v1',site,LIB,FILE,roster]));
}
// Select only from the original owner-commissioned bytes and independent
// outer pins. The canonical parser/renderer owns policy validity; this narrower
// check cannot enroll or give consent. Don't inspect or forward the notice.
function siteBinding(phase,site,actors,policyBytes,policyPin,bundlePin) {
  const roster=binding(site,actors);need(hex(policyPin) && hex(bundlePin));
  const pin=digest(JSON.stringify([roster,policyPin,bundlePin]));
  if (phase!=='install') {need(['reboot','restore'].includes(phase) && policyBytes==null);return pin;}
  need(Buffer.isBuffer(policyBytes) && policyBytes.length>0 && policyBytes.length<=49152 && digest(policyBytes)===policyPin);
  const header=['P0-COMMISSION-OFFICE-V1','owner-login='+actors.author.login,'owner-email='+actors.author.email];
  const match=['not-accepted','accept-notice'].some(choice=>{
    const prefix=Buffer.from([...header,'qbittorrent='+choice,'owner-mail=private-delivery','office=dedicated-document',''].join('\n'));
    const tail=policyBytes.subarray(prefix.length).toString('latin1');
    return policyBytes.subarray(0,prefix.length).equals(prefix) && tail.trim().length>0 &&
      !/^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9_-]*=)/m.test(tail);
  });
  need(match);return pin;
}
// Pinned host owns an exclusive phase lease and private records directory.
// An incomplete attempt cannot be reconstructed by calling install again.
function journal(root, phase, pin) {
  need(phase === 'install' && hex(pin) && path.isAbsolute(root) && fs.realpathSync(root) === root);
  const {O_DIRECTORY,O_RDONLY,O_NOFOLLOW,O_EXCL,O_CREAT,O_WRONLY} = fs.constants;
  const dir = fs.openSync(root,O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
  let index = 0;
  function once(label) {
    const fd = fs.openSync(`/proc/self/fd/${dir}/office-${label}.intent`,O_EXCL|O_CREAT|O_WRONLY|O_NOFOLLOW,0o600);
    try {fs.writeFileSync(fd,pin+'\n'+label+'\n');fs.fsyncSync(fd);} finally {fs.closeSync(fd);}
    fs.fsyncSync(dir);
  }
  try {
    const s = fs.fstatSync(dir); need(s.uid === process.getuid() && (s.mode & 0o7777) === 0o700 &&
      fs.readdirSync(`/proc/self/fd/${dir}`).length === 0);
    once('install');
    return {spend(label) {
      need(index >= 0 && index < actions.length && actions[index] === label);
      const next = index+1; index = -1; once(label); index = next;
    }, complete() {need(index === actions.length);}, close() {index = -1;fs.closeSync(dir);}};
  } catch (e) {fs.closeSync(dir);throw e;}
}
// Pure law used by the proposed transport. In particular, socketURL alone is
// NOT proof of the HTTP Origin or initiating frame. No host/path overrides.
const prefix = '(?:10\\.0\\.0[.-][A-Za-z0-9_]+/)?';
const entry = new RegExp('^/'+prefix+'web-apps/apps/documenteditor/main/index\\.html$');
const staticAsset = new RegExp('^/'+prefix+'(?:web-apps|sdkjs|fonts|dictionaries)/[\\w./-]+\\.(?:js|css|json|png|svg|gif|ico|woff2?|ttf|bin|wasm|cur)$','i');
function clean(raw, origin) {
  if (typeof raw !== 'string' || raw.length > 8192 || !raw.startsWith(origin+'/') || /[\\\s#]/.test(raw)) return null;
  const u = new URL(raw); return u.origin === origin && raw === u.href && !u.username && !u.password && !/%/.test(u.pathname) ? u : null;
}
function editorURL(raw) {const u = clean(raw,OFFICE); return !!u && entry.test(u.pathname);}
function editorAsset(raw) {const u=clean(raw,OFFICE);return !!u && staticAsset.test(u.pathname);}
function editorBoundary(repo,phase,role,action) {
  const writer=phase==='install' && (role==='author' && action==='author-edit' || role==='editor' && action==='editor-edit');
  need(writer || ['install','reboot','restore'].includes(phase) && role==='author' && action==='observe');
  const parent = item(repo); let key, child, used = false, stopped = false, spent=false;
  return {
    arm(label) {need(writer && label===action && !spent && !stopped);spent=true;},
    // The trusted interceptor supplies the key from the original Files editor config,
    // not from a socket URL or caller-selected host. Frame ID is transport-owned.
    bind(frame, docKey) {need(!stopped && !child && frame && typeof docKey === 'string' && /^[\w.-]{1,128}$/.test(docKey)); child=frame;key=docKey;},
    bootstrap({main,frameURL,url,method,type}) {
      return !stopped && main === true && frameURL === parent && method === 'GET' && type === 'Script' &&
        url === OFFICE+'/web-apps/apps/api/documents/api.js';
    },
    request({frame, parentURL, frameURL, url, method, type}) {
      if (stopped || !child || frame !== child || parentURL !== parent || method !== 'GET') return false;
      const u=clean(url,OFFICE);
      return !!u && (type === 'Document' ? entry.test(u.pathname) : editorURL(frameURL) && staticAsset.test(u.pathname));
    },
    socket({frame,parentURL,frameURL,url,origin}) {
      // A shared editor socket is not proven read-only merely because the UI
      // only uses Find. Refuse observation until the pinned viewer transport is known.
      if (!spent || stopped || !child || frame !== child || parentURL !== parent || origin !== OFFICE || !editorURL(frameURL) || used) return false;
      const u=clean(url,'wss://office.p0.home.arpa');
      const m=u && new RegExp('^/'+prefix+'doc/([\\w.-]+)/c/$').exec(u.pathname);
      if (!m || m[1] !== key || u.searchParams.size !== 2 || u.searchParams.get('EIO') !== '4' ||
        u.searchParams.get('transport') !== 'websocket') return false;
      used = true; return true;
    }, ready() {need(!stopped && used);}, close() {stopped=true;}
  };
}
// Match complete multipart bytes, not just the destination returned by upload-link.
// CDP may omit file entries. Absence/truncation is refusal BEFORE forwarding.
function uploadBytes(proof, seed) {
  if (!seed || !proof || !Array.isArray(proof.entries) || !proof.entries.length || proof.entries.length>16) return false;
  const match=/^multipart\/form-data; boundary=([A-Za-z0-9-]{8,80})$/.exec(proof.type);
  if (!match) return false;
  const chunks=[];
  for(const entry of proof.entries) {
    if(!keys(entry,['bytes']) || typeof entry.bytes!=='string' || entry.bytes.length>16384) return false;
    const b=Buffer.from(entry.bytes,'base64');if(b.toString('base64')!==entry.bytes)return false;chunks.push(b);
  }
  const sep='--'+match[1], body=Buffer.concat(chunks);
  const part=Buffer.from(sep+'\r\nContent-Disposition: form-data; name="file"; filename="'+FILE+'"\r\n'+
    'Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n\r\n');
  const root=Buffer.from(sep+'\r\nContent-Disposition: form-data; name="parent_dir"\r\n\r\n/\r\n');
  return ['', '\r\n'].some(end=>[[],[root]].some(prefix=>body.equals(Buffer.concat([...prefix,part,seed,Buffer.from('\r\n'+sep+'--'+end)]))));
}
// The session interceptor calls this before a Files business write (including
// redirect hops). Unarmed, repeated, cross-role and recovery writes fail closed.
function fileGate(phase,role,action,repo,email) {
  need(email==='officeeditor@p0.home.arpa');
  const C=require('./guest_seafile_contract.cjs');let armed=false, used=false, refused=false, upload, seed;
  return {
    arm(label) {need(phase==='install' && role==='author' && label===action && !armed && !used && !refused &&
      ['create','upload','grant-editor','revoke-editor'].includes(action));armed=true;},
    seed(bytes) {need(phase==='install' && action==='upload' && role==='author' && !seed && !armed && !used &&
      Buffer.isBuffer(bytes) && bytes.length>0 && bytes.length<=8192);seed=Buffer.from(bytes);},
    uploadTarget(raw) {
      need(armed && action==='upload' && !upload && typeof raw==='string' && raw.startsWith(FILES+'/seafhttp/upload-aj/') &&
        /^[a-f0-9-]{32,40}$/.test(raw.slice((FILES+'/seafhttp/upload-aj/').length)));upload=raw+'?ret-json=1';
    },
    write({main,documentURL,url,method,body,proof}) {
      if (!armed || !main || used || refused) {refused=true;return false;}
      const atLibrary=repo && documentURL===FILES+'/library/'+encodeURIComponent(repo)+'/'+encodeURIComponent(LIB)+'/';
      let ok = action==='create' && documentURL===C.MINE && url===FILES+'/api2/repos/?from=web' && method==='POST' && body===JSON.stringify({name:LIB,passwd:''});
      if (action==='upload') ok=atLibrary && method==='POST' && !!upload && url===upload && uploadBytes(proof,seed);
      if (action==='grant-editor') ok=documentURL===C.MINE && method==='PUT' && url===C.grant(repo) && typeof body==='string' &&
        body.includes('name="permission"\r\n\r\nrw\r\n') && C.readerForm(body.replace('name="permission"\r\n\r\nrw\r\n','name="permission"\r\n\r\nr\r\n'),email);
      if (action==='revoke-editor') {
        const u=clean(url,FILES);ok=documentURL===C.MINE && method==='DELETE' && !body && u && u.pathname===new URL(C.grant(repo)).pathname &&
          u.searchParams.size===3 && u.searchParams.get('p')==='/' && u.searchParams.get('share_type')==='user' && u.searchParams.get('username')===email;
      }
      if (ok) {armed=false;used=true;} else refused=true;
      return !!ok;
    },done() {need(!armed && !refused && used===(phase==='install' && ['create','upload','grant-editor','revoke-editor'].includes(action)));}
  };
}
module.exports = {FILES,OFFICE,LIB,FILE,item,binding,siteBinding,journal,digest,actions,editorURL,editorAsset,editorBoundary,fileGate};

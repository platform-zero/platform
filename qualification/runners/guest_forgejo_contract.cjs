'use strict';
// Guest-only phase inputs. The v2 owner, not this module, retains the INSTALL pin.
const {createHash} = require('node:crypto');
const fs = require('node:fs'), path = require('node:path');
const {need} = require('./guest_multi_origin.cjs');
const origin = 'https://forgejo.p0.home.arpa';
const actors = Object.freeze({owner:'fjowner', collaborator:'fjcollab', nonmember:'fjvisitor'});
const login = '/user/login', rotate = '/user/settings/change_password', account = '/user/settings/account';
const actions = ['owner-password','repository','issue','collaboration','collaborator-password','comment','nonmember-password'];
const id = s => typeof s === 'string' && /^[1-9][0-9]{0,18}$/.test(s);
function record(tag) {
  need(typeof tag === 'string' && /^[a-f0-9]{32}$/.test(tag));
  return {owner:actors.owner, collaborator:actors.collaborator, nonmember:actors.nonmember,
    repository:'shift-'+tag, title:'Shift check '+tag, body:'Handoff note '+tag, comment:'Reviewed note '+tag};
}
function digest(r) {
  const base = record(r.repository?.slice(6));
  const keys = [...Object.keys(base),'access','issue','issueId','commentId'];
  need(Object.keys(r).length === keys.length && Object.entries(base).every(([k,v])=>v===r[k]) &&
    ['read','write'].includes(r.access) && [r.issue,r.issueId,r.commentId].every(id));
  return createHash('sha256').update(JSON.stringify(keys.map(k=>r[k]))).digest('hex');
}
function source(r,pin) { need(digest(r)===pin); return Object.freeze({...r}); }
function installJournal(root) {
  const {O_CREAT,O_EXCL,O_WRONLY,O_NOFOLLOW,O_DIRECTORY,O_RDONLY} = fs.constants;
  need(path.resolve(root)===root && fs.realpathSync(root)===root);
  const dir = fs.openSync(root,O_DIRECTORY|O_NOFOLLOW|O_RDONLY), st = fs.fstatSync(dir);
  let i = 0;
  try { need(st.uid===process.getuid() && (st.mode&0o7777)===0o700); }
  catch (e) { fs.closeSync(dir); throw e; }
  return {close:()=>fs.closeSync(dir), spend(action) {
    need(i<actions.length && action===actions[i]);
    const fd = fs.openSync(`/proc/self/fd/${dir}/forgejo-${action}.intent`,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0o600);
    try { fs.writeFileSync(fd,`forgejo-install-v1\n${action}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.fsyncSync(dir); i++;
  }};
}
const repo = r => '/'+actors.owner+'/'+r.repository;
// Forgejo 17 submits these two stock forms as FormData, then navigates through
// a separate /-/fetch-redirect document post. Never accept files, duplicate
// fields, content edits on recovery, or a caller-selected redirect destination.
function fetchFields(body, action, r) {
  if(typeof body!=='string' || body.length>8192) return false;
  const [boundary]=body.split('\r\n'); if(!/^--[-A-Za-z0-9]{8,80}$/.test(boundary)) return false;
  const parts=body.split(boundary); if(parts.shift()!=='' || !['--','--\r\n'].includes(parts.pop())) return false;
  const q=new Map();
  for(const part of parts) {
    const m=/^\r\nContent-Disposition: form-data; name="([a-z_]+)"\r\n\r\n([^\r\n]*)\r\n$/.exec(part);
    if(!m || q.has(m[1])) return false; q.set(m[1],m[2]);
  }
  if(q.get('content')!==(action==='issue'?r.body:r.comment)) return false;
  q.delete('content');
  if(action==='comment') return !q.size;
  if(action!=='issue' || q.get('title')!==r.title) return false;
  q.delete('title');
  return [...q].every(([k,v])=>k==='edit_mode'?v==='true':
    ['ref','search','label_ids','milestone_id','project_id','assignee_ids','redirect_after_creation'].includes(k) &&
      (v==='' || (['milestone_id','project_id'].includes(k) && v==='0')));
}
function redirectOK(action,target,r) {
  const prefix=repo(r)+'/issues/';
  return typeof target==='string' && (action==='issue' ? target.startsWith(prefix) && id(target.slice(prefix.length)) :
    action==='comment' && target.startsWith(prefix+r.issue+'#issuecomment-') && id(target.slice((prefix+r.issue+'#issuecomment-').length)));
}
function gate(phase, role, r) {
  need(['install','reboot','restore'].includes(phase) && (Object.hasOwn(actors,role)||role==='anonymous'));
  const base=repo(r), collab=base+'/settings/collaboration';
  let pending=null, follow=null, destination=null; const used=new Set();
  const writes = () => ({login, [role+'-password']:rotate, repository:'/repo/create', issue:base+'/issues/new',
    collaboration:collab, comment:base+'/issues/'+r.issue+'/comments'});
  function arm(action,pathname) {
    need(!pending && !follow && !used.has(action) && role!=='anonymous' && Object.hasOwn(writes(),action) && writes()[action]===pathname &&
      (action==='login' || phase==='install' && (action===role+'-password' || role==='owner' && ['repository','issue','collaboration'].includes(action) ||
        role==='collaborator' && action==='comment' && id(r.issue))));
    if(action==='collaboration') need(id(r.issue) && id(r.issueId));
    pending={action,pathname}; used.add(action);
  }
  function policy(u,method,type,main,body) {
    if(u.origin!==origin || !main) return false;
    if(method==='POST') {
      if(follow && u.pathname==='/-/fetch-redirect' && !u.search && type==='Document') {
        const q=new URLSearchParams(body), ok=follow!=='refused' && destination!==null && q.size===1 && q.get('redirect')===destination;
        destination=null; follow=ok?null:'refused';
        return ok;
      }
      if(u.search || !pending || u.pathname!==pending.pathname) return false;
      const {action}=pending; pending=null;
      if(action==='issue' || action==='comment') {
        if(!['XHR','Fetch'].includes(type) || !fetchFields(body,action,r)) return false;
        follow=action; return true;
      }
      if(type!=='Document') return false;
      const q=new URLSearchParams(body);
      const only=(k,v)=>q.getAll(k).length===1 && q.get(k)===v;
      if(action==='login') return only('user_name',actors[role]);
      if(action==='collaboration') return only('collaborator',actors.collaborator) &&
        [...q.keys()].every(k=>k==='_csrf'||k==='collaborator');
      if(action==='repository') return only('repo_name',r.repository) && ['on','true'].includes(q.get('private'));
      return action===role+'-password';
    }
    if(method!=='GET') return false;
    const p=u.pathname;
    if(type!=='Document') return p.startsWith('/assets/') || p.startsWith('/avatars/') || p==='/favicon.ico' ||
      phase==='install' && role==='owner' && p==='/api/v1/users/search' &&
      u.searchParams.get('q')===actors.collaborator && ['Fetch','XHR'].includes(type);
    if(p===login) return !u.search || (u.searchParams.size===1 && u.searchParams.has('redirect_to') &&
      [base,base+'/issues/'+r.issue].includes(u.searchParams.get('redirect_to')));
    if(u.search) return false;
    if(p===base || id(r.issue) && p===base+'/issues/'+r.issue) return true;
    if(role==='anonymous') return false;
    if(p==='/' || p===account || p===rotate && phase==='install') return true;
    if(role==='owner' && (p===base+'/settings' || p===collab || phase==='install' &&
      (p==='/repo/create' || p===base+'/issues/new' || !r.issue && p.startsWith(base+'/issues/') && id(p.slice((base+'/issues/').length))))) return true;
    return false;
  }
  function acknowledge(action,target) {
    need(follow===action && destination===null && redirectOK(action,target,r)); destination=target;
  }
  return {arm,policy,acknowledge,settled:()=>need(!pending && !follow)};
}
module.exports={actors,origin,login,rotate,account,id,repo,record,digest,source,gate,installJournal,redirectOK};

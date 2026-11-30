'use strict';
const fs=require('node:fs'), path=require('node:path');
const {need,matrix,roomId,algorithm,roles,title}=require('./guest_element_contract.cjs');
const actions=new Set([...roles.flatMap(r=>['login-'+r,'key-'+r]),'create-room','invite-member','join-room','send-original']);
// root is a dedicated mode-0700 INSTALL directory under the existing v2 lease.
function installJournal(root, phase) {
  need(phase==='install' && path.isAbsolute(root) && fs.realpathSync(root)===root);
  const f=fs.constants, dir=fs.openSync(root,f.O_RDONLY|f.O_DIRECTORY|f.O_NOFOLLOW);
  function record(label) {
    const fd=fs.openSync(`/proc/self/fd/${dir}/element-${label}.intent`,f.O_WRONLY|f.O_NOFOLLOW|f.O_CREAT|f.O_EXCL,0o600);
    try {fs.writeFileSync(fd,'element-install-v1\n'+label+'\n');fs.fsyncSync(fd);} finally {fs.closeSync(fd);}
    fs.fsyncSync(dir);
  }
  try {const st=fs.fstatSync(dir);need(st.uid===process.getuid() && (st.mode&0o7777)===0o700);record('phase');}
  catch(e){fs.closeSync(dir);throw e;}
  let closed=false;
  return {spend(action){need(!closed && actions.has(action));record(action);},close(){need(!closed);closed=true;fs.closeSync(dir);}};
}
// Only the business-write lane of the existing per-hop browser policy. NEVER use
// its complement as a read allowlist. Auth/sync/device traffic needs its own policy.
function businessLane(role, journal, actors) {
  need(roles.includes(role));let pending=null, refused=false;
  function arm(action,room) {
    const owner={'create-room':'creator','invite-member':'creator','join-room':'member','send-original':'creator'};
    need(journal && !pending && !refused && owner[action]===role && (action==='create-room' ? room===null : roomId(room)));
    journal.spend(action);pending={action,room};
  }
  function matches(u,method,raw) {
    if (!pending || u.origin!==matrix || u.search || u.hash || u.username || u.password || typeof raw!=='string' || raw.length>65536) return false;
    const {room,action}=pending, p='/_matrix/client/v3/', r='rooms/'+encodeURIComponent(room);
    let body;try {body=JSON.parse(raw);} catch {return false;}
    if (!body || typeof body!=='object' || Array.isArray(body)) return false;
    let ok=false;
    if(action==='create-room') {
      const states=body.initial_state;
      ok=method==='POST' && u.pathname===p+'createRoom' && body.name===title &&
        Object.keys(body).every(k=>['name','visibility','preset','initial_state','creation_content','invite','invite_3pid'].includes(k)) &&
        (body.visibility??'private')==='private' && body.preset==='private_chat' && body.creation_content?.['m.federate']===false && Object.keys(body.creation_content).length===1 &&
        [body.invite,body.invite_3pid].every(v=>v===undefined || (Array.isArray(v)&&v.length===0)) && Array.isArray(states) &&
        states.some(s=>s.type==='m.room.encryption' && s.state_key==='' && s.content?.algorithm===algorithm) &&
        states.every(s=>s.state_key==='' && ['m.room.encryption','m.room.history_visibility','m.room.guest_access','m.room.join_rules'].includes(s.type) &&
          (s.type!=='m.room.join_rules' || s.content?.join_rule==='invite') &&
          (s.type!=='m.room.guest_access' || s.content?.guest_access==='forbidden') &&
          (s.type!=='m.room.history_visibility' || ['shared','joined','invited'].includes(s.content?.history_visibility))) &&
        new Set(states.map(s=>s.type)).size===states.length;
    } else if(action==='invite-member') ok=method==='POST' && u.pathname===p+r+'/invite' && Object.keys(body).length===1 && body.user_id===actors.member.mxid;
    else if(action==='join-room') ok=method==='POST' && [p+'join/'+encodeURIComponent(room),p+r+'/join'].includes(u.pathname) && !Object.keys(body).length;
    else if(action==='send-original') ok=method==='PUT' && u.pathname.startsWith(p+r+'/send/m.room.encrypted/') &&
      /^[A-Za-z0-9._~-]{1,160}$/.test(u.pathname.slice((p+r+'/send/m.room.encrypted/').length)) &&
      body.algorithm===algorithm && !('body' in body) && typeof body.ciphertext==='string' && body.ciphertext.length>0;
    if(ok) pending=null;return ok;
  }
  return {arm,allow(...args){try{if(!refused && matches(...args))return true;}catch{} refused=true;return false;},
    consumed(){need(!refused && pending===null);}};
}
module.exports={installJournal,businessLane};

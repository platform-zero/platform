'use strict';
// Internal to the v2 guest phase. No supplied host, arbitrary DAV path, account or command.
const {createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const origin = 'https://groupware.p0.home.arpa';
const people = Object.freeze({owner:'groupwriter', outsider:'groupvisitor'});
const actions = Object.freeze(['event','contact','compose','attach','save']);
const sha = data => createHash('sha256').update(data).digest('hex');
const hex = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const keyset = (v,names) => v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === names.length && names.every(k=>Object.hasOwn(v,k));
const uid = n => typeof n === 'string' && /^[1-9][0-9]{0,9}$/.test(n) && Number(n) < 2**32;
const home = role => {need(Object.hasOwn(people,role)); return `/SOGo/so/${people[role]}/`;};
const folders = {event:'Calendar', contact:'Contacts'};
const collection = (kind,role='owner') => {need(Object.hasOwn(folders,kind) && Object.hasOwn(people,role)); return `/SOGo/dav/${people[role]}/${folders[kind]}/personal/`;};
function davPath(kind,path) {
  const prefix=collection(kind);
  return typeof path==='string' && path.startsWith(prefix) && /^[a-zA-Z0-9_-]{1,128}\.(ics|vcf)$/.test(path.slice(prefix.length)) && path.endsWith(kind==='event'?'.ics':'.vcf');
}
function originals(nonce,day) {
  need(typeof nonce==='string' && /^[a-f0-9]{16}$/.test(nonce) && typeof day==='string' && /^20\d{6}$/.test(day));
  const date = new Date(`${day.slice(0,4)}-${day.slice(4,6)}-${day.slice(6,8)}T00:00:00Z`);
  need(date.toISOString().slice(0,10).replaceAll('-','')===day);
  const event='Review '+nonce, contact='Visitor '+nonce, subject='Notes '+nonce, body='Inventory notes '+nonce;
  const close=lines=>Buffer.from(lines.join('\r\n')+'\r\n');
  // Single personal objects. No invitations, recipients, addresses, external URLs or reminders.
  const files={event:close(['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//P0//Personal//EN','BEGIN:VEVENT',
    'UID:event-'+nonce,'DTSTAMP:'+day+'T090000Z','DTSTART:'+day+'T100000Z','DTEND:'+day+'T110000Z',
    'CLASS:PRIVATE','SUMMARY:'+event,'END:VEVENT','END:VCALENDAR']),
    contact:close(['BEGIN:VCARD','VERSION:3.0','UID:contact-'+nonce+'.vcf','FN:'+contact,'N:'+contact+';;;;','END:VCARD']),
    attach:Buffer.from('Private inventory worksheet\n'+nonce+'\n')};
  return {event,contact,subject,body,files};
}
function partPath(n,path) {
  const prefix=home('owner')+'Mail/0/folderDrafts/'+n+'/';
  return uid(n) && typeof path==='string' && path.startsWith(prefix) && /^\d+(?:\.\d+)*\/worksheet\.txt$/.test(path.slice(prefix.length)) && path.length<=256;
}
function oracle(data,site,nonce,day) {
  const v=originals(nonce,day);
  need(keyset(data,['site','nonce','day','event','contact','draft','draftText','attachment','part']) && hex(site) && data.site===site &&
    data.nonce===nonce && data.day===day && uid(data.draft) && partPath(data.draft,data.part) && data.attachment===sha(v.files.attach) && data.draftText===sha(v.subject+'\n'+v.body));
  for(const k of ['event','contact']) {
    const o=data[k];need(keyset(o,['path','uid','etag','sha256']) && davPath(k,o.path) && (k==='event' ? /^[0-9A-F]{1,8}(?:-[0-9A-F]{1,8}){3}$/.test(o.uid) && o.path===collection(k)+o.uid+'.ics' : o.uid==='contact-'+nonce+'.vcf' && o.path===collection(k)+o.uid) &&
      /^"[^"\r\n]{1,120}"$/.test(o.etag) && hex(o.sha256));
  }
  return data;
}
const mailView=n=>{need(uid(n));return home('owner')+'Mail/0/folderDrafts/'+n+'/view';};
const stages={event:['Calendar/personal/import'],contact:['Contacts/personal/import'],compose:['Mail/0/compose']};
function mailbox(data) {
  let {uids,threaded}=data;
  need(Array.isArray(uids) && uids.length<=17);
  if(uids.length && [true,1].includes(threaded)) {
    need(JSON.stringify(uids[0])==='["uid","level","first"]');
    uids=uids.slice(1).map(row=>{need(Array.isArray(row) && row.length===3);return row[0];});
  }
  need(uids.every(x=>typeof x==='number' || typeof x==='string'));
  const ids=uids.map(String);need(ids.every(uid) && ids.length<=16 && new Set(ids).size===ids.length);return ids;
}
function gate(role,phase,creating=false) {
  need(Object.hasOwn(people,role) && ['install','reboot','restore'].includes(phase));
  need(!creating || (phase==='install' && role==='owner'));
  const base=home(role);
  let index=0, pending=null, spool=null, composeAt=null, login=false, loginSpent=false, refused=false;
  const known=new Set();let selecting=false, expected=null, selected=null;
  let release;const bound=new Promise(resolve=>{release=resolve;});
  function policy(u,m,type,main,body,contentType='') {
    if(u.origin!==origin || u.username || u.password || u.hash || !main || /%|\\|\/\//.test(u.pathname)) return false;
    const p=u.pathname, get=m==='GET', app=p.startsWith(base) ? p.slice(base.length) : null;
    if(get && type!=='Document' && /^\/SOGo(?:\.woa)?\/WebServerResources\/[\w./@-]+$/.test(p))return true;
    if(get && !u.search && ['/','/SOGo/'].includes(p))return true;
    if(m==='POST' && !u.search && p==='/SOGo/connect' && login && !loginSpent && type==='XHR') {
      let actor;try {actor=JSON.parse(body).userName;} catch {return false;}
      if(actor!==people[role])return false;
      login=false; loginSpent=true;return true;
    }
    if(!loginSpent)return false;
    if(known.has(p) && get && !u.search)return true;
    if(m==='PROPFIND')return !u.search && [collection('event',role),collection('contact',role)].includes(p);
    if(get && type==='Document' && !u.search && p===base.slice(0,-1))return true;
    if(app===null)return false;
    if(selecting && get && !u.search && ['XHR','Fetch'].includes(type)) {
      const id=/^Mail\/0\/folderDrafts\/([1-9][0-9]{0,9})\/view$/.exec(app)?.[1];
      if(uid(id) && expected===id) {selected=id;selecting=false;known.add(p);return true;}
    }
    if(get && type==='Document' && !u.search && /^(?:|view|(?:Calendar|Contacts|Mail)\/view)$/.test(app))return true;
    if(!['XHR','Fetch'].includes(type))return false;
    // Only stock template/list reads. Some list queries use POST; some mutations use GET.
    if(get && /^(?:Calendar\/(?:UIxCalMainView|dayview|weekview|calendarslist|eventsblocks|eventslist|taskslist)|Contacts\/(?:UIxContactFoldersView|addressbook|addressbooksList)|Mail\/(?:UIxMailMainFrame|UIxMailFolderTemplate|UIxMailViewTemplate|UIxMailEditor|mailAccounts|0\/view|0\/folder(?:Drafts|INBOX)\/view))$/.test(app))return true;
    if(m==='POST' && !u.search && /^(?:Mail\/(?:unseenCount|0\/folder(?:Drafts|INBOX)\/(?:headers|view|changes))|Contacts\/personal\/(?:view|headers))$/.test(app))return true;
    if(creating && spool && get && !u.search && app===`Mail/0/folderDrafts/${spool}/edit`)return true;
    if(!creating || !pending || u.search || (pending==='compose' ? !get : m!=='POST'))return false;
    // Stock auto-save is five minutes. Refuse delayed effects rather than racing that timer.
    if(['attach','save'].includes(pending) && (composeAt===null || performance.now()-composeAt>60000))return false;
    if(pending==='attach' && !contentType.startsWith('multipart/form-data;'))return false;
    if(pending==='save') {
      if(!contentType.startsWith('application/json') || typeof body!=='string' || body.length>16384)return false;
      let d;try {d=JSON.parse(body);}catch {return false;}
      if(!d || !['to','cc','bcc'].every(k=>Array.isArray(d[k]) && !d[k].length))return false;
    }
    const matches=stages[pending] || [`Mail/0/folderDrafts/${spool}/save`];
    if(matches.includes(app)) {if(pending==='compose')composeAt=performance.now();pending=null;index++;return true;}
    return false;
  }
  return {policy(u,m,...args){const ok=policy(u,m,...args); if(!ok && (m!=='GET' || /\/(?:compose|send|save|deleteAttachment|markMessageRead)$/.test(u.pathname)))refused=true; return ok;},
    async browserPolicy(u,m,...args){
      // Angular can request edit before Playwright has delivered the compose response body.
      // Pause that hop, do not admit an arbitrary transient id to avoid the race.
      if(creating && index===3 && !spool && m==='GET' && u.origin===origin && u.pathname.startsWith(base+'Mail/0/folderDrafts/') && u.pathname.endsWith('/edit')) {
        let timer;try {await Promise.race([bound,new Promise(resolve=>{timer=setTimeout(resolve,3000);})]);}finally{clearTimeout(timer);}
      }
      return this.policy(u,m,...args);
    },
    login(){need(!loginSpent && !login);login=true;},
    arm(a){need(!refused && creating && loginSpent && !pending && actions[index]===a && (index<3 || spool));pending=a;},
    spool(id){need(!spool && index===3 && typeof id==='string' && /^newDraft\d{1,10}-\d{1,10}$/.test(id));spool=id;release();},
    readDav(kind,path){need(davPath(kind,path));known.add(path);},
    davCredential(u,m){return loginSpent && u.origin===origin && !u.search && !u.hash && !u.username && !u.password &&
      (m==='PROPFIND' && Object.keys(folders).some(k=>u.pathname===collection(k,role)) || m==='GET' && known.has(u.pathname) && Object.keys(folders).some(k=>davPath(k,u.pathname)));},
    selectDraft(id){need(role==='owner' && !creating && loginSpent && selected===null && !selecting && uid(id));expected=id;selecting=true;},
    readMail(n){need(role==='outsider' || selected===n);known.add(mailView(n));},
    attachment(n,path){need((role==='outsider' || selected===n) && partPath(n,path));known.add(path);},
    done(){need(!refused && !selecting && loginSpent && !pending && index===(creating?actions.length:0));}};
}
module.exports={origin,people,actions,sha,hex,uid,home,collection,davPath,originals,oracle,mailView,mailbox,gate};

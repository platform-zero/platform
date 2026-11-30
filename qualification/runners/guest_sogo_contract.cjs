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
    contact:close(['BEGIN:VCARD','VERSION:3.0','UID:contact-'+nonce,'FN:'+contact,'N:'+contact+';;;;','END:VCARD']),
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
    const o=data[k];need(keyset(o,['path','uid','etag','sha256']) && davPath(k,o.path) && o.uid===k+'-'+nonce &&
      /^"[^"\r\n]{1,120}"$/.test(o.etag) && hex(o.sha256));
  }
  return data;
}
const mailView=n=>{need(uid(n));return home('owner')+'Mail/0/folderDrafts/'+n+'/view';};
const stages={event:['Calendar/personal/import'],contact:['Contacts/personal/import'],compose:['Mail/0/compose']};
function gate(role,phase,creating=false) {
  need(Object.hasOwn(people,role) && ['install','reboot','restore'].includes(phase));
  need(!creating || (phase==='install' && role==='owner'));
  const base=home(role);
  let index=0, pending=null, spool=null, login=false, loginSpent=false, refused=false;
  const known=new Set();let selecting=false, expected=null, selected=null;
  function policy(u,m,type,main) {
    if(u.origin!==origin || u.username || u.password || u.hash || !main || /%|\\|\/\//.test(u.pathname)) return false;
    const p=u.pathname, get=m==='GET', app=p.startsWith(base) ? p.slice(base.length) : null;
    if(get && type!=='Document' && /^\/SOGo(?:\.woa)?\/WebServerResources\/[\w./@-]+$/.test(p))return true;
    if(get && !u.search && ['/','/SOGo/'].includes(p))return true;
    if(m==='POST' && !u.search && p==='/SOGo/connect' && login && !loginSpent) {login=false; loginSpent=true;return true;}
    if(!loginSpent)return false;
    if(known.has(p) && get && !u.search)return true;
    if(m==='PROPFIND')return !u.search && [collection('event',role),collection('contact',role)].includes(p);
    if(app===null)return false;
    if(selecting && get && !u.search && ['XHR','Fetch'].includes(type)) {
      const id=/^Mail\/0\/folderDrafts\/([1-9][0-9]{0,9})\/view$/.exec(app)?.[1];
      if(uid(id) && (expected===null || expected===id)) {selected=id;selecting=false;known.add(p);return true;}
    }
    if(get && type==='Document' && !u.search && /^(?:|view|(?:Calendar|Contacts|Mail)\/view)$/.test(app))return true;
    // Native reads only, including the named XHR list operations, not every POST under /so/.
    if(['XHR','Fetch'].includes(type) && /^(?:(?:Calendar|Contacts|Mail)(?:\/personal|\/0(?:\/folder(?:Drafts|INBOX))?)?\/)?(?:view|eventsblocks|eventslist|contactslist|messages|folders|accounts|preferences|userDefaults)$/.test(app) &&
       (get || (m==='POST' && /\/(?:eventsblocks|eventslist|contactslist|messages)$/.test(app))))return true;
    if(m!=='POST' || u.search || !['XHR','Fetch'].includes(type) || !creating || !pending)return false;
    const matches=stages[pending] || [`Mail/0/folderDrafts/${spool}/${pending==='attach'?'saveAttachment':'save'}`];
    if(matches.includes(app)) {pending=null;index++;return true;}
    return false;
  }
  return {policy(u,m,...args){const ok=policy(u,m,...args); if(!ok && m!=='GET')refused=true; return ok;},
    login(){need(!loginSpent && !login);login=true;},
    arm(a){need(!refused && creating && loginSpent && !pending && actions[index]===a && (index<3 || spool));pending=a;},
    spool(id){need(!spool && index===3 && typeof id==='string' && /^[A-Za-z0-9_-]{1,128}$/.test(id));spool=id;},
    readDav(kind,path){need(davPath(kind,path));known.add(path);},
    selectDraft(id){need(role==='owner' && !creating && loginSpent && selected===null && !selecting && (id===null || uid(id)));expected=id;selecting=true;},
    readMail(n){need(role==='outsider' || selected===n);known.add(mailView(n));},
    attachment(n,path){need(partPath(n,path));known.add(path);},
    done(){need(!refused && !selecting && loginSpent && !pending && index===(creating?actions.length:0));}};
}
module.exports={origin,people,actions,sha,hex,uid,home,collection,davPath,originals,oracle,mailView,gate};

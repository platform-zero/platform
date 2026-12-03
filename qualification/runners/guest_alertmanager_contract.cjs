'use strict';
// Private inputs from the enclosing v2 case, never URLs, sessions or asserted success.
const {createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const APP = 'https://alerts.p0.home.arpa', AUTH = 'https://auth.p0.home.arpa';
const EDGE = 'https://keycloak-auth.p0.home.arpa', HOME = APP+'/', SESSION = EDGE+'/oauth2/auth';
const roles = ['operator','excluded'];
const uuid = x => typeof x === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x);
const keys = (x,ks) => x && typeof x === 'object' && !Array.isArray(x) &&
  Object.keys(x).length === ks.length && ks.every(k=>Object.hasOwn(x,k));
const digest = x => createHash('sha256').update(x).digest('hex');
const stamp = s => typeof s === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(s) && Number.isFinite(Date.parse(s));
function matcher(m) {
  return keys(m,['name','value','isRegex','isEqual']) && m.name==='case' && typeof m.value==='string' &&
    /^[a-f0-9]{16}$/.test(m.value) && m.isRegex===false && m.isEqual===true;
}
// expectedSha256 is the gate's independent pin of the *completed original* silence producer,
// not a hash computed by the caller from an arbitrary current Alertmanager row.
function bind({phase,siteId,actors,witnessBytes,expectedSha256,originalPin}) {
  need(uuid(siteId) && keys(actors,roles));
  for (const role of roles) {
    const a=actors[role];
    need(keys(a,['login','email','subject','firstUseSha256']) && uuid(a.subject) && typeof a.firstUseSha256==='string' &&
      /^[0-9a-f]{64}$/.test(a.firstUseSha256) && typeof a.login==='string' && /^[a-z][a-z0-9-]{1,31}$/.test(a.login) &&
      [a.login+'@p0.invalid',a.login+'@p0.home.arpa'].includes(a.email));
  }
  need(['subject','login','email','firstUseSha256'].every(k=>actors.operator[k]!==actors.excluded[k]));
  need(Buffer.isBuffer(witnessBytes) && witnessBytes.length>0 && witnessBytes.length<=4096 && digest(witnessBytes)===expectedSha256);
  const w=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(witnessBytes));
  need(keys(w,['kind','siteId','operatorSubject','silenceId','silenceComment','silenceCreatedBy','silenceMatchers','silenceStartedAt','silenceEndsAt']) &&
    w.kind==='alertmanager-original-silence' && w.siteId===siteId && w.operatorSubject===actors.operator.subject && uuid(w.silenceId) &&
    Array.isArray(w.silenceMatchers) && w.silenceMatchers.length===1 && matcher(w.silenceMatchers[0]) &&
    w.silenceComment==='Original private synthetic-only qualification '+w.silenceMatchers[0].value &&
    [actors.operator.login,'p0v3-qualification'].includes(w.silenceCreatedBy) && stamp(w.silenceStartedAt) && stamp(w.silenceEndsAt) &&
    Date.parse(w.silenceStartedAt)<Date.parse(w.silenceEndsAt));
  const pin=digest(JSON.stringify(['guest-alertmanager-silence-v1',siteId,expectedSha256,
    ...roles.map(r=>[r,actors[r].subject,actors[r].login,actors[r].email,actors[r].firstUseSha256])]));
  need(phase==='install' ? originalPin===null : ['reboot','restore'].includes(phase) && originalPin===pin);
  return {w,pin};
}
function session(role,actor,status,h) {
  need(roles.includes(role) && status===202);
  for (const [k,v] of [['user',actor.subject],['preferred-username',actor.login],['email',actor.email]])
    need(Array.isArray(h[k]) && h[k].length===1 && h[k][0]===v);
  // Fresh opt-in outsider has no memberships. An absent group header alone is never
  // authentication: require all three exact identity headers and the auth-only 202.
  need(Array.isArray(h.groups));
  if (role==='operator') need(h.groups.length===1 && h.groups[0].split(',').map(s=>s.trim()).sort().join(',')==='operators,users');
  else need(h.groups.length===0 || (h.groups.length===1 && h.groups[0]===''));
}
const detail = w => HOME+'#/silences/'+w.silenceId;
function rendered(w,url,body) {
  need(url===detail(w) && typeof body==='string' && body.length<=65536 && body.includes(w.silenceComment));
  const value=w.silenceMatchers[0].value;
  need(new RegExp(`(?<![\\w-])case\\s*=\\s*(?:"${value}"|${value}(?![\\w-]))`).test(body.replaceAll(w.silenceComment,'')));
}
function row(w,r) {
  need(r?.id===w.silenceId && r.status?.state==='active' && r.comment===w.silenceComment && r.createdBy===w.silenceCreatedBy &&
    r.startsAt===w.silenceStartedAt && r.endsAt===w.silenceEndsAt && Date.parse(r.startsAt)<=Date.now() && Date.now()<Date.parse(r.endsAt) &&
    Array.isArray(r.matchers) && r.matchers.length===1 && matcher(r.matchers[0]) && r.matchers[0].value===w.silenceMatchers[0].value);
}
function noMarkers(w,body) {
  need(typeof body==='string' && body.length<=65536 && [w.silenceId,w.silenceCreatedBy,w.silenceComment,w.silenceMatchers[0].value].every(s=>!body.includes(s)));
}
module.exports={APP,AUTH,EDGE,HOME,SESSION,roles,bind,session,detail,rendered,row,noMarkers};

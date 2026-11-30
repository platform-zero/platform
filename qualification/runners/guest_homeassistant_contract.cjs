'use strict';
// Private inputs from v2 custody, not a CLI, catalog, status file or appliance receipt.
const {createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const HOME = 'https://home.p0.home.arpa', SESSION = 'https://keycloak-auth.p0.home.arpa/oauth2/auth';
const trigger = 'input_boolean.reading_check', result = 'input_boolean.reading_complete';
const automation = 'automation.complete_reading_check';
const names = Object.freeze({[trigger]:'Reading checklist', [result]:'Reading checklist complete'});
const roles = ['owner','regular'];
const keys = (v,ks) => v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === ks.length && ks.every(k=>Object.hasOwn(v,k));
const uuid = s => typeof s === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(s);
const loginName = s => typeof s==='string' && /^[a-z][a-z0-9]{2,23}$/.test(s) &&
  !['admin','administrator','root','guest','system','default','support','rssobserver','true','false','null','yes','off','p0verify'].includes(s);
const nativeId = s => typeof s === 'string' && /^[a-f0-9]{32}$/.test(s);
const contextId = s => typeof s === 'string' && /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(s);
const digest = x => createHash('sha256').update(JSON.stringify(x)).digest('hex');
const groups = role => role === 'owner' ? ['operators','users'] : ['home-web'];
function binding(site, actors) {
  need(uuid(site) && keys(actors,roles));
  for (const r of roles) {
    const a = actors[r];
    need(keys(a,['login','subject','haLogin','haId']) && uuid(a.subject) && nativeId(a.haId));
    for (const s of [a.login,a.haLogin]) need(loginName(s));
  }
  for (const k of ['login','subject','haLogin','haId']) need(actors.owner[k] !== actors.regular[k]);
  return digest(['ha-checklist-v1',site,...roles.map(r=>[r,actors[r].login,actors[r].subject,groups(r),actors[r].haLogin,actors[r].haId])]);
}
function edge(role,a,status,h) {
  need(roles.includes(role) && status === 202);
  for (const [k,v] of Object.entries({user:a.subject,'preferred-username':a.login,
    email:a.login+(role==='owner'?'@p0.invalid':'@p0.home.arpa')})) need(Array.isArray(h[k]) && h[k].length===1 && h[k][0]===v);
  need(h.groups.length===1 && JSON.stringify(h.groups[0].split(',').map(s=>s.trim()).sort())===JSON.stringify(groups(role)));
}
function identity(role,id,u) {
  need(roles.includes(role) && nativeId(id) && u?.id===id && u.is_owner===(role==='owner') && u.is_admin===(role==='owner'));
}
// Do not compare a post-restart entity's last_changed to the original time. Use
// the recorder row in the original interval. Retain microseconds (not JS Date ms).
function micros(iso) {
  const m = typeof iso==='string' && /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?(Z|\+00:00)$/.exec(iso);
  need(m); const n = Date.parse(m[1]+'Z')*1000 + Number((m[2]||'').padEnd(6,'0'));
  need(Number.isSafeInteger(n) && n>0); return n;
}
function ruleState(rule) {
  need(rule?.entity_id===automation && rule.name==='Complete reading check' && rule.state==='on' && rule.ruleId==='p0_reading_check_v1');
  return rule.lastTriggered;
}
function transition(t,r,regularId,rule) {
  need(t.entity_id===trigger && r.entity_id===result && t.state==='on' && r.state==='on' &&
    nativeId(regularId) && t.context?.user_id===regularId && contextId(t.context.id) && contextId(r.context?.id) &&
    r.context.id!==t.context.id && r.context.parent_id===t.context.id);
  const event={triggerTime:t.last_changed,resultTime:r.last_changed,ruleTime:ruleState(rule),triggerContext:t.context.id,resultContext:r.context.id};
  validEvent(event);return event;
}
function validEvent(e) {
  need(keys(e,['triggerTime','resultTime','ruleTime','triggerContext','resultContext']) && contextId(e.triggerContext) &&
    contextId(e.resultContext) && e.triggerContext!==e.resultContext);
  const start=micros(e.triggerTime), fired=micros(e.ruleTime), end=micros(e.resultTime);
  need(start<=fired && fired<=end && end-start<=30e6);
}
function phaseInput({phase,site,actors,original,journal}) {
  const pin=binding(site,actors);
  if (phase==='install') need(original===null && typeof journal==='function');
  else {
    need(['reboot','restore'].includes(phase) && journal==null && keys(original,['binding','event']) && original.binding===pin);
    validEvent(original.event);
  }
  return pin;
}
function period(e) {
  validEvent(e);
  const time=(us,ms)=>new Date(Math.floor(us/1000)+ms).toISOString();
  return {type:'history/history_during_period', start_time:time(micros(e.triggerTime),-1000),
    end_time:time(micros(e.resultTime),1000), entity_ids:[trigger,result], include_start_time_state:false,
    significant_changes_only:false, minimal_response:false, no_attributes:true};
}
function recorded(rows,e) {
  validEvent(e); need(keys(rows,[trigger,result]));
  for (const [id,time] of [[trigger,e.triggerTime],[result,e.resultTime]]) {
    need(Array.isArray(rows[id]) && rows[id].length>0 && rows[id].length<=16);
    const on=rows[id].filter(v=>v.s==='on');
    need(on.length===1 && typeof on[0].lu==='number' && Math.round(1e6*on[0].lu)===micros(time) &&
      Math.round(1e6*(on[0].lc??on[0].lu))===micros(time));
  }
}
module.exports={HOME,SESSION,roles,trigger,result,automation,names,loginName,binding,edge,identity,ruleState,transition,phaseInput,period,recorded};

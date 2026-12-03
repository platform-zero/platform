'use strict';
// Appliance browser contract only. No legacy native assertion or bootstrap authority.
const crypto = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const APP = 'https://grafana.p0.home.arpa', AUTH = 'https://auth.p0.home.arpa', EDGE = 'https://keycloak-auth.p0.home.arpa';
const LOGIN = APP+'/login', SESSION = EDGE+'/oauth2/auth', CALLBACK = EDGE+'/oauth2/callback';
const roles = ['maintainer','viewer'];
const metric = 'process_start_time_seconds{instance="prometheus:9090",job="prometheus"}';
const ds = {type:'prometheus',uid:'p0-prometheus'}, title = 'Local Prometheus start time';
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hex = s => typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
const uuid = s => typeof s==='string' && /^[a-f0-9]{8}-[a-f0-9]{4}(?:-[a-f0-9]{4}){2}-[a-f0-9]{12}$/.test(s);
const pos = x => Number.isSafeInteger(x) && x>0;
const keys = (x,ks) => x && typeof x==='object' && !Array.isArray(x) && Object.keys(x).length===ks.length && ks.every(k=>Object.hasOwn(x,k));
function canonical(x) {
  if (Array.isArray(x)) return x.map(canonical);
  if (x && typeof x==='object') return Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])]));
  return x;
}
const pin = x=>sha(JSON.stringify(canonical(x)));
function roster(site,actors,assigned) {
  need(uuid(site) && keys(actors,roles));
  for(const r of roles){const a=actors[r]; need(keys(a,['login','email','subject','nativePasswordSha256',...(assigned?['orgId','nativeId']:[])]) &&
    typeof a.login==='string' && /^[a-z][a-z0-9]{2,23}$/.test(a.login) && !['root','admin','administrator','labowner','p0verify'].includes(a.login) && a.email===a.login+'@p0.home.arpa' && uuid(a.subject) &&
    (!assigned || (pos(a.nativeId) && pos(a.orgId))) && hex(a.nativePasswordSha256));}
  for(const k of ['subject','email','login','nativePasswordSha256',...(assigned?['nativeId']:[])]) need(actors.maintainer[k]!==actors.viewer[k]);
  if(assigned)need(actors.maintainer.orgId===actors.viewer.orgId);
}
function binding(site,actors){roster(site,actors,true);
  return pin(['p0-grafana-local-history-v1',site,actors]);
}
function model(b){need(hex(b)); const uid='local-'+b.slice(0,16); return {
  uid,title:'Private observability '+uid,schemaVersion:41,timezone:'utc',refresh:'',
  panels:[{id:1,type:'table',title,datasource:ds,gridPos:{x:0,y:0,w:24,h:10},
    targets:[{refId:'A',datasource:ds,expr:metric,instant:true,range:false,format:'table'}],
    fieldConfig:{defaults:{},overrides:[{matcher:{id:'byName',options:'Value'},properties:[{id:'unit',value:'none'},{id:'decimals',value:3}]}]}}]};}
const pathFor = m=>'/d/'+m.uid+'/'+m.title.toLowerCase().replaceAll(' ','-');
function windowAt(at){need(Number.isSafeInteger(at) && /^[1-9]\d{9}$/.test(String(at)) && at%60===0);
  return {from:String((at-60)*1000),to:String(at*1000)};}
function queries(at){windowAt(at);return [metric,`scalar(timestamp(${metric}))`].map(expr=>
  '/api/datasources/proxy/uid/p0-prometheus/api/v1/query?'+new URLSearchParams({query:expr,time:String(at)}));}
const stamp = x=>typeof x==='string' && /^[1-9]\d{9}(?:\.\d{1,9})?$/.test(x);
function sample(at,v,t){windowAt(at); need(v.status==='success' && t.status==='success' && !v.warnings && !t.warnings &&
  v.data.resultType==='vector' && v.data.result.length===1 && t.data.resultType==='scalar');
  const row=v.data.result[0], labels=row.metric, clock=t.data.result;
  need(keys(labels,['__name__','job','instance']) && labels.__name__==='process_start_time_seconds' &&
    labels.job==='prometheus' && labels.instance==='prometheus:9090' && Array.isArray(row.value) && row.value.length===2 &&
    row.value[0]===at && Array.isArray(clock) && clock.length===2 && clock[0]===at && stamp(row.value[1]) && stamp(clock[1]));
  const value=row.value[1], scrape=clock[1];
  const ns=s=>{const [whole,frac='']=s.split('.');return BigInt(whole+frac.padEnd(9,'0'));};
  const end=ns(String(at));need(ns(value)<=ns(scrape) && ns(scrape)<=end && end-ns(scrape)<=60000000000n);
  return {at,value,scrape}; // raw scrape time, NOT the query evaluation time
}
function rendered(headers,cells,s){
  const required=['Time','instance','job','Value']; need(headers.length===cells.length && headers.length<=5 &&
    new Set(headers).size===headers.length && required.every(k=>headers.includes(k)) && headers.every(k=>required.includes(k)||k==='__name__'));
  const row=Object.fromEntries(headers.map((h,i)=>[h,cells[i]]));
  // Decimal comparison, not truncation or a rounded/formatted KPI. Fail closed if not representable.
  const dec=x=>x.includes('.')?x.replace(/0+$/,'').replace(/\.$/,''):x;
  need(stamp(row.Value) && dec(row.Value)===dec(s.value) && row.job==='prometheus' && row.instance==='prometheus:9090' &&
    (!Object.hasOwn(row,'__name__') || row.__name__==='process_start_time_seconds') &&
    row.Time===new Date(s.at*1000).toISOString().replace('T',' ').replace('.000Z',''));
}
function identity(role,a,user,orgs){need(roles.includes(role) && user.isGrafanaAdmin===false && user.id===a.nativeId &&
  user.orgId===a.orgId && user.login===a.login && user.email===a.email && Array.isArray(orgs) && orgs.length===1 &&
  orgs[0].orgId===a.orgId && orgs[0].role===(role==='maintainer'?'Editor':'Viewer'));}
function stored(role,m,id,reply,creator){const {dashboard:d,meta}=reply; need(d.id===id && d.uid===m.uid && d.version===1 &&
  d.title===m.title && d.panels.length===1 && d.panels[0].id===1 && d.panels[0].type==='table' && d.panels[0].title===title &&
  d.panels[0].datasource.uid===ds.uid && d.panels[0].targets.length===1 && d.panels[0].targets[0].expr===metric &&
  meta.createdBy===creator && meta.url===pathFor(m) && meta.canSave===(role==='maintainer') && meta.canEdit===(role==='maintainer'));
  // Bind the saved query itself before treating this readback hash as the original.
  // A target may name a different datasource from the panel default.
  const panel=d.panels[0], query=panel.targets[0];
  need(panel.datasource.type===ds.type && query.datasource?.type===ds.type && query.datasource.uid===ds.uid &&
    query.refId==='A' && query.instant===true && query.range===false && query.format==='table');
  return pin(d);}
function input({phase,site,actors,original,originalPin,journalRoot}){const b=binding(site,actors);
  if(phase==='install') need(original===null && originalPin===null && typeof journalRoot==='string');
  else {need(['reboot','restore'].includes(phase) && journalRoot==null && hex(originalPin) && pin(original)===originalPin &&
    keys(original,['binding','dashboardOrigin','uid','id','datasourceId','dashboardSha256','issuerPins','history']) &&
    original.dashboardOrigin==='editor-api' && original.binding===b && original.uid===model(b).uid &&
    pos(original.id) && pos(original.datasourceId) && hex(original.dashboardSha256) && keys(original.issuerPins,roles) && roles.every(r=>hex(original.issuerPins[r])) &&
    keys(original.history,['at','value','scrape']) && stamp(original.history.value) && stamp(original.history.scrape)); windowAt(original.history.at);}
  return b;}
module.exports={APP,AUTH,EDGE,LOGIN,SESSION,CALLBACK,roles,metric,ds,title,sha,hex,keys,pin,pos,roster,binding,model,pathFor,windowAt,queries,sample,rendered,identity,stored,input};

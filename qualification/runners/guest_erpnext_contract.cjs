'use strict';
// Service-local part of the pinned v2 browser phase. No URL/doctype/method overrides.
const {createHash} = require('node:crypto');
const {need, one} = require('./guest_multi_origin.cjs');
const ERP = 'https://erp.p0.home.arpa', AUTH = 'https://auth.p0.home.arpa', EDGE = 'https://keycloak-auth.p0.home.arpa';
const COMPANY = 'Wattle Creek Workshop';
const company = {name:COMPANY, company_name:COMPANY, abbr:'WCW', country:'Australia', default_currency:'AUD'};
const group = 'All Customer Groups', territory = 'All Territories';
const groups = {operator:['operators','users'], restricted:['erp-web']};
const roles = Object.keys(groups), phases = ['install','reboot','restore'];
const hash = x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const pin = s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
const uuid = s=>typeof s==='string' && /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/.test(s);
const key = s=>typeof s==='string' && /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$/.test(s);
const customerName = s=>typeof s==='string' && /^Workshop customer [0-9a-f]{24}$/.test(s);
const stamp = s=>typeof s==='string' && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?$/.test(s);
const keys = (v,a)=>v && Object.keys(v).sort().join('|')===a.slice().sort().join('|');
function binding(p) {
  need(keys(p,['siteId','policySha256','bundleSha256','actors','company']) && uuid(p.siteId) && pin(p.policySha256) && pin(p.bundleSha256) && p.company===COMPANY && keys(p.actors,roles));
  const rows = roles.map(role=>{
    const a=p.actors[role]; need(keys(a,['login','email','subject']) && uuid(a.subject) && /^[a-z][a-z0-9]{2,23}$/.test(a.login) && !/^(admin|administrator|system|root|guest|default|support|rssobserver|p0verify|true|false|null|yes|off)$/.test(a.login));
    need(a.email===a.login+(role==='operator'?'@p0.invalid':'@p0.home.arpa'));
    return [role,a.login,a.email,a.subject,groups[role]];
  });
  need(rows[0][1]!==rows[1][1] && rows[0][3]!==rows[1][3]);
  return hash(['erp-desk-1',p.siteId,p.policySha256,p.bundleSha256,COMPANY,...rows]);
}
function original(o,b) {
  need(keys(o,['binding','companyCreated','customerId','customerCreated','customerName']) && o.binding===b && stamp(o.companyCreated) && stamp(o.customerCreated) && key(o.customerId) && customerName(o.customerName));
}
function verifyGroups(role,a,status,h) {
  need(status===202 && keys(h,['user','email','preferred-username','groups']) && Object.values(h).every(v=>Array.isArray(v)&&v.length===1));
  need(h.user[0]===a.subject && h.email[0]===a.email && h['preferred-username'][0]===a.login && h.groups[0].split(',').map(x=>x.trim()).sort().join('|')===groups[role].join('|'));
}
function verifyRoles(role,rows) {
  const scoped=role==='operator'?'P0v3 Ledger Operator':'P0v3 Desk Visitor';
  need(roles.includes(role) && Array.isArray(rows) && rows.includes(scoped) && rows.every(r=>[scoped,'Guest','All','Desk User'].includes(r)));
}
const route = (dt,id)=>{need(['Company','Customer'].includes(dt) && key(id));return ERP+'/app/'+dt.toLowerCase()+'/'+encodeURIComponent(id);};
const resource = (dt,id)=>{route(dt,id);return '/api/resource/'+dt+'/'+encodeURIComponent(id);};
const saveMethod='frappe.desk.form.save.savedocs', who='/api/method/frappe.auth.get_logged_user';
// Permit a small set of Desk read RPCs. No generic frappe.call, file upload,
// setup wizard, document mutation, notification mark-read or REST fallback.
const reads=new Set(['frappe.desk.form.load.getdoctype','frappe.desk.form.load.getdoc','frappe.desk.search.search_link',
 'frappe.desk.reportview.get','frappe.desk.reportview.get_count','frappe.desk.listview.get_list_settings',
 'frappe.desk.form.load.get_docinfo','frappe.desk.form.load.get_user_permissions','frappe.desk.desktop.get_workspace_sidebar_items',
 'frappe.desk.desktop.get_desktop_page','frappe.desk.notifications.get_open_count']);
function appGate(phase,role,a) {
  need(phases.includes(phase) && roles.includes(role));
  let pendingLogin=null, logged=false, expected=null, spent=false, customer=null, violation=false;
  function policy(u,m,t,main,body){
    if(u.origin!==ERP || !main) return false;
    const p=u.pathname, rpc=p.startsWith('/api/method/')?p.slice(12):null, xhr=['Fetch','XHR'].includes(t);
    if(m==='GET' && t!=='Document' && /^\/assets\/[A-Za-z0-9_./@-]+$/.test(p))return true;
    if(m==='GET' && !u.search && p==='/login' && t==='Document')return true;
    const q=m==='POST'?new URLSearchParams(body):u.searchParams;
    if(m==='POST' && xhr && !u.search && pendingLogin && ['/','/api/method/login'].includes(p) && (p!=='/' || one(q,'cmd','login')) &&
        (!q.has('cmd') || one(q,'cmd','login')) && one(q,'usr',a.email) && one(q,'pwd',pendingLogin) && [...q.keys()].every(k=>['cmd','usr','pwd','device'].includes(k))) {
      pendingLogin=null; logged=true; return true;
    }
    if(!logged)return false;
    if(m==='GET' && t==='Document' && !u.search){
      return ['/app','/app/home','/app/customer',route('Company',COMPANY).slice(ERP.length),...(customer?[route('Customer',customer).slice(ERP.length)]:[])].includes(p);
    }
    if(!xhr)return false;
    if(m==='GET' && !u.search && [who,...(role==='operator'?[resource('Company',COMPANY)]:[]),...(customer?[resource('Customer',customer)]:[])].includes(p))return true;
    if(!['GET','POST'].includes(m) || m==='POST'&&u.search || !rpc || q.has('cmd')&&!one(q,'cmd',rpc))return false;
    if(reads.has(rpc)){
      const dt=q.get('doctype');
      if(rpc==='frappe.desk.form.load.getdoc' || rpc==='frappe.desk.form.load.get_docinfo')
        return one(q,'doctype',dt) && (dt==='Company' && role==='operator' && one(q,'name',COMPANY) ||
               dt==='Customer' && !!customer && one(q,'name',customer));
      if(rpc==='frappe.desk.search.search_link')return role==='operator' && !q.get('query') &&
        one(q,'doctype',dt) && ['Customer Group','Territory'].includes(dt);
      if(rpc.startsWith('frappe.desk.reportview.') || rpc==='frappe.desk.listview.get_list_settings')
        return role==='operator' && one(q,'doctype','Customer');
      return true;
    }
    if(m!=='POST' || rpc!==saveMethod || !expected || spent || !one(q,'action','Save') || q.getAll('doc').length!==1 || [...q.keys()].some(k=>!['cmd','action','doc'].includes(k)))return false;
    const d=JSON.parse(q.get('doc')); if(d.doctype!=='Customer'||d.__islocal!==1||d.docstatus!==0||d.owner!==a.email||d.customer_name!==expected||d.customer_type!=='Individual'||d.customer_group!==group||d.territory!==territory)return false;
    expected=null; spent=true; return true;
  }
  return {
    policy(u,m,...args){let ok=false;try{ok=policy(u,m,...args);}finally{if(!ok && !['GET','HEAD'].includes(m))violation=true;}return !!ok;},
    login(pw){need(!pendingLogin&&!logged&&pin(pw));pendingLogin=pw;},
    bind(id){need(key(id)&&(!customer||customer===id));customer=id;},
    arm(name){need(logged && phase==='install' && role==='operator' && !customer && !expected && !spent && customerName(name));expected=name;},
    done(){need(!violation && logged && !pendingLogin && !expected && !!customer && spent===(phase==='install'&&role==='operator'));}
  };
}
module.exports={ERP,AUTH,EDGE,company,group,territory,roles,phases,key,pin,stamp,customerName,binding,original,verifyGroups,verifyRoles,route,resource,appGate,saveMethod,who};

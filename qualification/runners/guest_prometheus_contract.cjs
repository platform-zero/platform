'use strict';
const {createHash} = require('node:crypto');
const {need,one} = require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback} = require('./guest_searxng.cjs');
const {expression,ORIGIN,SERIES} = require('./guest_prometheus_history.cjs');
const AUTH='https://auth.p0.home.arpa', EDGE='https://keycloak-auth.p0.home.arpa';
const ENTRY=ORIGIN+'/query', SESSION=EDGE+'/oauth2/auth', CALLBACK=EDGE+'/oauth2/callback';
const ISSUER=AUTH+'/realms/p0v3', USERINFO=ISSUER+'/protocol/openid-connect/userinfo';
const roles=['operator','excluded'];
const hex=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
const uuid=s=>typeof s==='string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(s);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const keys=(o,ks)=>o && typeof o==='object' && !Array.isArray(o) && Object.keys(o).length===ks.length && ks.every(k=>Object.hasOwn(o,k));
function oraclePin(o) {
  need(keys(o,['binding','installIntent','window']) && hex(o.binding) && hex(o.installIntent));
  const w=o.window;
  need(keys(w,['end','series','samples','sha256']) && w.series===SERIES && Array.isArray(w.samples) &&
    w.samples.length>=2 && w.samples.length<=8 && w.sha256===hash([ORIGIN,expression(w.end),w.samples]));
  return hash(['prometheus-window-v1',o.binding,o.installIntent,w.sha256]);
}
function inputs({phase,site,caseIntent,phaseIntent,ownerEnrollmentPin,trustPin,actors,original,installOraclePin,journal}) {
  need(uuid(site) && hex(trustPin) && hex(ownerEnrollmentPin) && hex(caseIntent) && hex(phaseIntent) && caseIntent!==phaseIntent && keys(actors,roles));
  const rows=roles.map(role=>{
    const a=actors[role];
    need(keys(a,['subject','login','email']) && uuid(a.subject) && typeof a.login==='string' && /^[a-z][a-z0-9]{2,23}$/.test(a.login) &&
      a.email===a.login+(role==='operator'?'@p0.invalid':'@p0.home.arpa'));
    need(a.login===(role==='operator'?'labowner':'metricsvisitor'));
    return [role,a.subject,a.login,a.email];
  });
  for(const i of [1,2,3]) need(rows[0][i]!==rows[1][i]);
  const binding=hash(['prometheus--workflow--web--browser',ORIGIN,site,caseIntent,ownerEnrollmentPin,trustPin,...rows]);
  if(phase==='first-use') need(original===null && installOraclePin===null && typeof journal==='function');
  else need(['reboot','restore'].includes(phase) && journal==null && hex(installOraclePin) &&
    oraclePin(original)===installOraclePin && original.binding===binding && original.installIntent!==phaseIntent);
  return binding;
}
function gateway(role,a,status,h) {
  const names=['user','preferred-username','email','groups'];
  need(keys(h,names) && names.every(n=>Array.isArray(h[n])));
  if(role==='visitor') { need(a==null && status===401 && names.every(n=>!h[n].length)); return; }
  need(roles.includes(role) && status===202 && names.slice(0,3).every((k,i)=>h[k].length===1 &&
    h[k][0]===[a.subject,a.login,a.email][i]));
  const gs=h.groups;
  if(role==='operator') need(gs.length===1 && gs[0].split(',').map(s=>s.trim()).sort().join(',')==='operators,users');
  else need(!gs.length || (gs.length===1 && gs[0]==='')); // Explicitly ungrouped; no other app grant.
}
// CDP per-hop policy for fresh(). No metric writes, graph/range lookup at now,
// admin/rules endpoints, unbound form submission or product sockets.
function gate(role,setup,consoleGate) {
  need([...roles,'visitor'].includes(role) && (!setup || role!=='visitor'));
  let hop='entry',state,tab,armed,posts=0,end,querySpent=false,violation=false;
  const principal=role!=='visitor';
  function policy(u,m,type,main,body) {
    const doc=main && type==='Document', xhr=main && ['XHR','Fetch'].includes(type);
    if(hop==='console') return consoleGate.policy(u,m,type,main,body);
    if(hop==='userinfo') {
      if(u.href!==USERINFO || !xhr || m!=='GET') return false;
      hop='checked-issuer'; return true;
    }
    if(doc && m==='GET') {
      if(u.href===ENTRY && hop==='entry') { hop='start'; return true; }
      if(hop==='start' && authorization(u,'p0v3-edge',CALLBACK,ENTRY)) { state=u.searchParams.get('state');hop='login';return true; }
      if(principal && hop==='login' && validCallback(u,state) && (setup?posts===1 && setup.redeemed():posts===2)) { hop='callback';return true; }
      if(u.href===ENTRY && hop==='callback') { hop='returned';return true; }
      if(u.href===SESSION && hop==='gateway') { hop='gateway-read';return true; }
      if(principal && u.href===ENTRY && hop==='bound') { hop='product';return true; }
    }
    if(u.origin===AUTH) {
      if(type!=='Document' && m==='GET') return u.pathname.startsWith('/resources/') || u.pathname==='/favicon.ico';
      if(!principal || !doc || hop!=='login') return false;
      if(setup && posts===1) return setup.policy(u,m);
      if(m==='POST' && u.href===armed && authn(u.href)) { armed=null;posts++;return true; }
      return !setup && posts===1 && m==='GET' && u.pathname==='/realms/p0v3/login-actions/authenticate' && one(u.searchParams,'client_id','p0v3-edge') &&
        one(u.searchParams,'tab_id',tab) && u.searchParams.has('execution') && [...u.searchParams].every(([k,v])=>
          ['client_id','execution','tab_id','session_code','client_data'].includes(k) && one(u.searchParams,k,v) && /^[A-Za-z0-9._~+/=-]{1,4096}$/.test(v));
    }
    if(role!=='operator' || !['returned','product'].includes(hop) || u.origin!==ORIGIN || !main) return false;
    if(!doc && m==='GET' && (/^\/(assets|static)\//.test(u.pathname) || u.pathname==='/favicon.ico')) return true;
    if(!xhr) return false;
    if(m==='GET' && !u.search && ['/api/v1/status/buildinfo','/api/v1/status/flags'].includes(u.pathname)) return true;
    if(hop!=='product' || !end || u.pathname!=='/api/v1/query' || querySpent) return false;
    const q=m==='GET'?u.searchParams:m==='POST' && !u.search?new URLSearchParams(body):null;
    if(!q || !one(q,'query',expression(end)) || ![...q.keys()].every(k=>['query','time'].includes(k)) || q.getAll('time').length>1) return false;
    querySpent=true; return true;
  }
  return {
    policy(...args) { let ok=false;try {ok=policy(...args);} finally {
      if(!ok && (!['GET','HEAD'].includes(args[1]) || (args[0].origin===ORIGIN && args[0].pathname.startsWith('/api/v1/query')))) violation=true;
    } return ok; },
    edgeForm(url) { need(principal && hop==='login' && !armed && authn(url) && posts<(setup?1:2));
      const id=new URL(url).searchParams.get('tab_id');
      if(!posts) {tab=id;if(setup) setup.bindTab(id);} else need(tab===id);
      armed=url; },
    callback:u=>validCallback(u,state),
    checkGateway() { need(hop===(principal?'returned':'login'));hop='gateway'; },
    checked(actor,status,h) { need(hop==='gateway-read');gateway(role,actor,status,h);hop='bound'; },
    history(t) { need(role==='operator' && hop==='product' && !end);expression(t);end=t; },
    issuer() { need(principal && hop==='product' && (role!=='operator' || querySpent));hop='console'; },
    userinfo() { need(hop==='console');consoleGate.done();hop='userinfo'; },
    done() { need(!violation && !armed && hop===(principal?'checked-issuer':'bound')); },
  };
}
module.exports={inputs,oraclePin,gate,gateway,roles,hex,AUTH,EDGE,ORIGIN,ENTRY,SESSION,ISSUER,USERINFO};

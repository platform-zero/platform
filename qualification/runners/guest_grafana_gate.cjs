'use strict';
const {need,one} = require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback} = require('./guest_searxng.cjs');
const C = require('./guest_grafana_contract.cjs');
const {APP,AUTH,EDGE,LOGIN,CALLBACK,SESSION} = C;
function gate({role,phase,actor,model,at,entry=LOGIN,setup=null}) {
  need(['install','reboot','restore'].includes(phase) && (!setup || phase==='install'));
  const anon=role==='anonymous', w=C.windowAt(at), dash=C.pathFor(model);
  const view=dash+'?'+new URLSearchParams({...w,timezone:'utc'}), byUid='/api/dashboards/uid/'+model.uid;
  need(anon ? entry===APP+view && !actor : C.roles.includes(role) && entry===LOGIN);
  let hop='entry',state,armed,posts=0,native=null,datasourceId=null,authenticated=false,save=null,saved=false,onDashboard=false,query=false,refused=false;
  function policy(u,m,type,main,raw) {
    const doc=type==='Document',xhr=main && ['XHR','Fetch'].includes(type);
    if(main && doc && m==='GET' && hop==='entry' && u.href===entry){hop='redirect';return true;}
    if(u.origin===AUTH){
      if(m==='GET' && !doc && u.pathname.startsWith('/resources/'))return true;
      if(!main || !doc)return false;
      if(hop==='redirect' && m==='GET' && authorization(u,'p0v3-edge',CALLBACK,entry)){state=u.searchParams.get('state');hop='idp';return true;}
      if(anon || hop!=='idp')return false;
      if(setup && posts===1)return setup.policy(u,m);
      if(!setup && posts===1 && m==='GET' && u.pathname==='/realms/p0v3/login-actions/authenticate' &&
         one(u.searchParams,'client_id','p0v3-edge') && one(u.searchParams,'tab_id',tab))return true;
      if(m==='POST' && armed===u.href && authn(u.href)){armed=null;posts++;return true;}
      return false;
    }
    if(u.origin===EDGE && main && doc && m==='GET'){
      if(!anon && hop==='idp' && (setup ? posts===1 && setup.redeemed() : posts===2) && validCallback(u,state)){hop='callback';return true;}
      if(hop==='check' && u.href===SESSION){hop='read-gateway';return true;}
      return false;
    }
    if(anon || u.origin!==APP || !main)return false;
    const path=u.pathname;
    if(m==='GET' && !doc && path.startsWith('/public/'))return true;
    if(m==='GET' && doc && u.href===LOGIN && hop==='callback'){hop='returned';return true;}
    if(hop==='bound' && !setup && m==='GET' && doc && u.href===LOGIN){hop='app';return true;}
    if(hop!=='app')return false;
    if(u.href===LOGIN && xhr && m==='POST' && native && !authenticated){const p=JSON.parse(raw);
      if(!C.keys(p,['user','password']) || p.user!==actor.login || C.sha(p.password)!==native)return false;
      native=null;authenticated=true;return true;}
    if(!authenticated)return false;
    if(m==='GET'){
      if(doc){onDashboard=u.href===APP+view;return onDashboard || [APP+'/',APP+'/profile',...(role==='viewer'?[APP+'/dashboard/new']:[])].includes(u.href);}
      return xhr && ['/api/user','/api/user/orgs','/api/org','/api/user/preferences','/api/frontend/settings',byUid,
        '/api/datasources/uid/p0-prometheus',...C.queries(at),
        '/apis/dashboard.grafana.app/v1/namespaces/default/dashboards/'+model.uid].includes(path+u.search);
    }
    if(m==='POST' && xhr && save && u.href===APP+'/api/dashboards/db' && raw===save){save=null;saved=true;return true;}
    if(m==='POST' && xhr && onDashboard && path==='/api/ds/query' && [...u.searchParams].every(([k,v])=>one(u.searchParams,k,v) &&
       ((k==='ds_type' && v==='prometheus') || (k==='requestId' && /^[a-zA-Z0-9_-]{1,64}$/.test(v))))){
      if(typeof raw!=='string' || raw.length>16384)return false;
      const p=JSON.parse(raw), q=p.queries?.[0]; if(!datasourceId || !C.keys(p,['from','to','queries']) || !Array.isArray(p.queries) ||
        p.from!==w.from || p.to!==w.to || p.queries.length!==1 || !C.keys(q.datasource,['type','uid']) ||
        (Object.hasOwn(q,'datasourceId') && q.datasourceId!==datasourceId) ||
        !Object.keys(q).every(k=>['refId','datasource','datasourceId','expr','instant','range','format','requestId',
          'utcOffsetSec','editorMode','legendFormat','maxDataPoints','intervalMs','interval','exemplar'].includes(k)) ||
        q.exemplar===true || q.refId!=='A' || q.expr!==C.metric || q.datasource?.uid!==C.ds.uid || q.datasource.type!=='prometheus' ||
        q.instant!==true || q.range===true || q.format!=='table')return false;
      query=true;return true; // read-only Grafana datasource query, also on recovery
    }
    return false;
  }
  let tab=null;
  return {view,byUid,
    policy(u,m,...args){let ok=false;try{ok=policy(u,m,...args);}finally{if(!ok && !['GET','HEAD'].includes(m))refused=true;}return !!ok;},
    edgeForm(url){const u=new URL(url);need(!anon && hop==='idp' && !armed && posts<(setup?1:2) && authn(url));
      if(!posts){tab=u.searchParams.get('tab_id');setup?.bindTab(tab);}need(one(u.searchParams,'tab_id',tab));armed=url;},
    checkGateway(){need(hop===(anon?'idp':'returned'));hop='check';},
    checked(a,status,h){need(hop==='read-gateway' && C.keys(h,['user','preferred-username','email','groups']));
      if(anon)need(a==null && status===401 && Object.values(h).every(v=>Array.isArray(v)&&!v.length));
      else {need(a===actor && status===202);for(const [k,v] of Object.entries({user:a.subject,'preferred-username':a.login,email:a.email,groups:'grafana-web'}))
        need(Array.isArray(h[k]) && h[k].length===1 && h[k][0]===v);}
      hop='bound';},
    nativeLogin(password){need(!setup && !anon && hop==='app' && !authenticated && !native && C.sha(password)===actor.nativePasswordSha256);native=actor.nativePasswordSha256;},
    bindDatasource(d){need(authenticated && datasourceId===null && C.pos(d.id) && d.orgId===actor.orgId &&
      d.uid===C.ds.uid && d.type===C.ds.type && d.access==='proxy' && d.readOnly===true && d.url==='http://prometheus:9090');
      datasourceId=d.id;return d.id;},
    armSave(){need(phase==='install' && role==='maintainer' && authenticated && !save && !saved);save=JSON.stringify({dashboard:model,overwrite:false});return save;},
    done(){need(!refused && !armed && !save && !native && ((anon || setup)?hop==='bound':authenticated && query && saved===(phase==='install' && role==='maintainer')));},
  };
}
module.exports={gate};

#!/usr/bin/env node
'use strict';
// Offline predicates and one-use file controls only; never launch Chromium or a service.
const test=require('node:test'), A=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const C=require('./guest_grafana_contract.cjs'),{gate}=require('./guest_grafana_gate.cjs'),{journal,grafanaPhase,mailReturn}=require('./guest_grafana_phase.cjs');
const {enrollment}=require('./guest_seafile_identity.cjs');
const site='ab763793-6428-4db3-bf6f-cdf918e17ec9', at=1735732800, value='1735732000.12', scrape='1735732792.317';
const actors=Object.fromEntries(C.roles.map((r,i)=>[r,{login:'metric'+r,email:'metric'+r+'@p0.home.arpa',nativeId:i+3,orgId:1,
  nativePasswordSha256:C.sha(String(i).repeat(64)),subject:'10234567-abcd-4cde-b89a-12345678900'+i}]));
const b=C.binding(site,actors),m=C.model(b),v={status:'success',data:{resultType:'vector',result:[{metric:{__name__:'process_start_time_seconds',job:'prometheus',instance:'prometheus:9090'},value:[at,value]}]}},
 t={status:'success',data:{resultType:'scalar',result:[at,scrape]}};
const history={at,value,scrape},original={binding:b,dashboardOrigin:'editor-api',uid:m.uid,id:21,datasourceId:5,dashboardSha256:'d'.repeat(64),issuerPins:{maintainer:'a'.repeat(64),viewer:'b'.repeat(64)},history};
test('historical source value AND raw timestamp at one original instant',()=>{
  A.deepEqual(C.sample(at,v,t),history);A.notDeepEqual(C.queries(at),C.queries(at+60));
  for(const [reply,clock] of [[v,{...t,data:{...t.data,result:[at+60,scrape]}}],
    [v,{...t,data:{...t.data,result:[at,String(at)+'.000000001']}}], [v,{...t,data:{...t.data,result:[at,String(at-61)]}}],
    [{...v,data:{...v.data,result:[{...v.data.result[0],value:[at,'42']}]}},t],[{...v,data:{...v.data,result:[]}},t]]) A.throws(()=>C.sample(at,reply,clock));
});
test('stock table must display the labelled historical row, not header, health or a new sample',()=>{
  const headers=['Time','instance','job','Value'],row=['2025-01-01 12:00:00','prometheus:9090','prometheus',value+'0'];C.rendered(headers,row,history);
  for(const wrong of [[],['prometheus'],[...row.slice(0,3),'42'],[...row.slice(0,3),'1735732000.121'],[row[0],'node:9100',...row.slice(2)],['2025-01-01 12:01:00',...row.slice(1)]])A.throws(()=>C.rendered(headers,wrong,history));
});
test('signed-in native Editor/Viewer, same org/record, no admin substitution',()=>{
  for(const role of C.roles){const a=actors[role],user={id:a.nativeId,isGrafanaAdmin:false,orgId:a.orgId,login:a.login,email:a.email},
    org=[{orgId:1,role:role==='viewer'?'Viewer':'Editor'}];C.identity(role,a,user,org);
    A.throws(()=>C.identity(role,a,{...user,isGrafanaAdmin:true},org));A.throws(()=>C.identity(role,a,user,[{orgId:1,role:'Admin'}]));
    A.throws(()=>C.identity(role,a,{...user,id:1},org));
    const meta={createdBy:actors.maintainer.login,url:C.pathFor(m),canEdit:role==='maintainer',canSave:role==='maintainer'},d={dashboard:{...m,id:21,version:1},meta};
    A.ok(C.hex(C.stored(role,m,21,d,actors.maintainer.login)));A.throws(()=>C.stored(role,m,21,{...d,meta:{...meta,canSave:!meta.canSave}},actors.maintainer.login));}
});
test('saved dashboard must read back the original instant-table query and both datasource references',()=>{
  for(const role of C.roles){
    const read=change=>{
      // Product JSON has independent panel and target objects, even when the submitted model shares them.
      const dashboard={...JSON.parse(JSON.stringify(m)),id:21,version:1},panel=dashboard.panels[0];
      change(panel,panel.targets[0]);
      return C.stored(role,m,21,{dashboard,meta:{createdBy:actors.maintainer.login,url:C.pathFor(m),
        canEdit:role==='maintainer',canSave:role==='maintainer'}},actors.maintainer.login);
    };
    A.ok(C.hex(read(()=>{})));
    for(const change of [(p,q)=>{q.datasource.uid='other';},(p,q)=>{q.datasource.type='other';},
      p=>{p.datasource.type='other';},(p,q)=>{q.instant=false;},(p,q)=>{q.range=true;},
      (p,q)=>{q.format='time_series';},(p,q)=>{q.refId='B';}]) A.throws(()=>read(change));
  }
});
test('held recovery oracle is checked before browser, credential or journal access',async()=>{
  const inputs={phase:'restore',site,actors,original,originalPin:C.pin(original),journalRoot:null};C.input(inputs);
  const promoted={...original,dashboardOrigin:'editor-ui'};
  for(const override of [{original:promoted,originalPin:C.pin(promoted)},{original:null},{original:{...original,history:{...history,scrape:'1735732793'}}},{journalRoot:'/unopened'},
    {actors:{...actors,viewer:{...actors.viewer,nativePasswordSha256:'0'.repeat(64)}}}]){
    let touched=false;await A.rejects(grafanaPhase({...inputs,...override,browser:{contexts(){touched=true;}},custody(){touched=true;}}),/grafana-inputs/);A.equal(touched,false);}
});
function session(role,phase,badGroups=null){const actor=actors[role],g=gate({role,phase,actor,model:m,at});
 const call=(url,method='GET',type='Document',body)=>g.policy(new URL(url),method,type,true,body),seen=(...args)=>A.equal(call(...args),true);
 const state='nonce',auth=C.AUTH+'/realms/p0v3/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:C.CALLBACK,
  response_type:'code',state,code_challenge_method:'S256',code_challenge:'a'.repeat(43),scope:'openid profile email groups'});
 seen(C.LOGIN);seen(auth);const url=C.AUTH+'/realms/p0v3/login-actions/authenticate?client_id=p0v3-edge&tab_id=t&execution=e&session_code=c';
 for(let i=0;i<2;i++){g.edgeForm(url);seen(url,'POST');}seen(C.CALLBACK+'?state=nonce&code=c');seen(C.LOGIN);g.checkGateway();seen(C.SESSION);
 g.checked(actor,202,{user:[actor.subject],email:[actor.email],'preferred-username':[actor.login],groups:[badGroups||'grafana-web']});seen(C.LOGIN);
 const pass=String(C.roles.indexOf(role)).repeat(64);g.nativeLogin(pass);seen(C.LOGIN,'POST','XHR',JSON.stringify({user:actor.login,password:pass}));return {call,g};}
test('private route binds original subject and only grafana-web; one exact create, no retry',()=>{
 A.throws(()=>session('viewer','install','grafana-web,operators'));const {call,g}=session('maintainer','install'),body=g.armSave();
 A.equal(call(C.APP+'/api/dashboards/db','POST','XHR',body),true);A.throws(()=>g.armSave());A.equal(call(C.APP+'/api/dashboards/db','POST','XHR',body),false);
 for(const [role,phase] of [['viewer','install'],['maintainer','reboot'],['maintainer','restore']]){const {call,g}=session(role,phase);A.throws(()=>g.armSave());
   A.equal(call(C.APP+'/api/dashboards/db','POST','XHR',body),false);}
});
test('recovery permits only the original panel query, not another window or save',()=>{
 const {call,g}=session('viewer','restore'),target=C.APP+'/api/ds/query?ds_type=prometheus&requestId=Q1';A.ok(call(C.APP+g.view));
 const ds={id:5,orgId:1,...C.ds,access:'proxy',readOnly:true,url:'http://prometheus:9090'};
 A.throws(()=>g.bindDatasource({...ds,readOnly:false}));g.bindDatasource(ds);
 const query={...C.windowAt(at),queries:m.panels[0].targets};A.ok(call(target,'POST','XHR',JSON.stringify(query)));g.done();
 for(const wrong of [{...query,to:String((at+60)*1000)},{...query,queries:[{...query.queries[0],expr:'up'}]}])A.equal(call(target,'POST','XHR',JSON.stringify(wrong)),false);
 A.throws(()=>g.done());
});
test('mail return accepts only the original GET link and at most one exact same-tab continuation',async()=>{
 const main={}, setup=enrollment();setup.bindTab('original');setup.redeemed=()=>true;
 const base=C.AUTH+'/realms/p0v3/login-actions/', link=base+'action-token?client_id=p0v3-edge&key=synthetic.only.fixture';
 const continuation=base+'required-action?client_id=p0v3-edge&tab_id=original&client_data=fixture';
 const callback=C.CALLBACK+'?state=bound&code=fixture';
 const req=(url,to,prev=null,frame=main,method='GET')=>({url:()=>url,redirectedFrom:()=>prev,method:()=>method,
   isNavigationRequest:()=>true,frame:()=>frame,response:async()=>({status:()=>302,headerValue:async n=>n==='location'?to:null})});
 await mailReturn(req(callback,C.LOGIN,req(link,callback)),main,setup,link);
 await mailReturn(req(callback,C.LOGIN,req(continuation,callback,req(link,continuation))),main,setup,link);
 for(const bad of [
   req(continuation,callback,req(link,continuation),{}),
   req(continuation,callback,req(link,continuation),main,'POST'),
   req(continuation,C.LOGIN,req(link,continuation)),
   req(continuation.replace('original','other'),callback,req(link,continuation)),
   req(continuation,callback,req(continuation,continuation,req(link,continuation))),
   req(link,callback,req(link,link)),
   req(link,C.LOGIN),
 ])await A.rejects(mailReturn(req(callback,C.LOGIN,bad),main,setup,link));
 await A.rejects(mailReturn(req(callback,C.LOGIN,req(link,callback)),main,{...setup,redeemed:()=>false},link));
});

test('exclusive fsynced install intent survives a lost acknowledgement',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'gf-audit-'));try{for(const phase of ['reboot','restore'])A.throws(()=>journal(root,phase,'content'));
 const j=journal(root,'install','content');A.throws(()=>j.spend('api-seed-dashboard',b));j.spend('enroll-maintainer',b);j.close();A.throws(()=>journal(root,'install','content'));
 A.deepEqual(fs.readdirSync(root),['grafana-enroll-maintainer.intent']);}finally{fs.rmSync(root,{recursive:true});}
});

'use strict';
// Documents and Web/FS doubles only. No browser, network, guest, kernel or result packet.
const test=require('node:test'), assert=require('node:assert/strict');
const os=require('node:os'), fs=require('node:fs'), path=require('node:path');
const rec=require('./guest_jupyterhub_record.cjs'), phase=require('./guest_jupyterhub_phase.cjs');
const {mailLink,formGate,entry}=require('./guest_jupyterhub_login.cjs');
const roles=['alice','bob','outsider'], subjects=Object.fromEntries(roles.map((r,i)=>[r,`00000000-0000-4000-8000-00000000000${i}`]));
const site='a'.repeat(64),people=phase.binding(site,subjects),name='p0v3-'+'a'.repeat(24)+'.ipynb';
const sample={cell_type:'code',id:'originalcell',execution_count:1,source:[rec.code],outputs:[{output_type:'stream',name:'stdout',text:['5','5\n']}]};
const bytes=(c,more={})=>Buffer.from(JSON.stringify({nbformat:4,cells:[c],...more}));
const expected={id:sample.id,count:1}, hash=rec.native(bytes(sample),expected), source={name,people,...expected,hash};
const sourcePin=rec.digest(JSON.stringify([people,name,expected.id,expected.count,hash]));

test('exact original stdout, cell and raw bytes; actor/site/oracle swaps rejected',()=>{
  phase.original('restore',sourcePin,source,people); assert.throws(()=>phase.binding(site,{...subjects,outsider:subjects.alice}));
  for(const change of [{cell_type:'markdown'}, {id:'differentcell'}, {execution_count:2},{execution_count:true},{source:'other'},
    {outputs:[{...sample.outputs[0],name:'stderr'}]}, {outputs:[{...sample.outputs[0],text:'155\n'}]},
    {outputs:[...sample.outputs,...sample.outputs]}]) assert.throws(()=>rec.native(bytes({...sample,...change}),expected));
  assert.throws(()=>rec.native(bytes(sample,{cells:[sample,sample]}),expected));
  assert.notEqual(rec.native(bytes(sample,{metadata:{changed:true}}),expected),hash);
  for(const key of ['name','id','count','hash','people']) assert.throws(()=>phase.original('reboot',sourcePin,{...source,[key]:'different'},people));
  assert.throws(()=>phase.original('restore',sourcePin,source,phase.binding('b'.repeat(64),subjects)));
  assert.throws(()=>phase.original('install',sourcePin,source,people));
});

test('recovery: no Bob/outsider spawn GET or POST, kernel creation, file write or actor enrollment',()=>{
  for(const role of ['bob','outsider']){
    for(const url of ['/hub/spawn','/hub/spawn/'+role,'/hub/spawn-pending/'+role,'/user/'+role+'/lab','/hub/api/users/'+role+'/server'])
      for(const method of ['GET','POST']) assert.equal(phase.recoveryHop(role,name,new URL(rec.origin+url),method),false);
    assert.equal(phase.recoveryHop(role,name,new URL(rec.paths(name).tree),'GET'),true);
    assert.equal(phase.recoveryHop(role,name,new URL(rec.origin+'/hub/home'),'GET'),true);
  }
  for(const [p,m] of [['/user/alice/api/sessions','POST'],['/user/alice/api/contents/'+name,'PUT'],['/user/bob/lab','GET'],['/hub/spawn/bob','POST']])
    assert.equal(phase.recoveryHop('alice',name,new URL(rec.origin+p),m),false);
  for(const p of ['reboot','restore']) for(const action of ['create','rename','execute','save','start-bob','quota-outsider','redeem-alice','change-bob','enroll-outsider'])
    assert.equal(phase.permitted(p,action),false);
});

test('spawn, exact new-file rename, save and stop are not free or repeatable requests',()=>{
  const spent=new Set(), created={path:null}, writes=phase.writeFence('alice','install',name,spent,created);
  const tryIt=(p,m,body)=>writes(new URL(rec.origin+p),m,JSON.stringify(body));
  assert.equal(phase.slotHop('bob',name,new URL(rec.origin+'/hub/spawn/bob'),'GET',spent),false);
  spent.add('start-bob');assert.equal(phase.slotHop('bob',name,new URL(rec.origin+'/hub/spawn/bob'),'GET',spent),true);
  assert.equal(phase.slotHop('outsider',name,new URL(rec.origin+'/hub/spawn/bob'),'POST',spent),false);
  const root='/user/alice/api/contents';assert.equal(tryIt(root,'POST',{type:'notebook'}),false);
  spent.add('create');assert.equal(tryIt(root,'POST',{type:'notebook'}),true);assert.equal(tryIt(root,'POST',{type:'notebook'}),false);
  created.path='Untitled1.ipynb';spent.add('rename');assert.equal(tryIt(root+'/Untitled2.ipynb','PATCH',{path:name}),false);
  assert.equal(tryIt(root+'/'+created.path,'PATCH',{path:name}),true);assert.equal(tryIt(root+'/'+created.path,'PATCH',{path:name}),false);
  assert.equal(tryIt(root+'/'+name,'PUT',{}),false);spent.add('save');assert.equal(tryIt(root+'/'+name,'PUT',{}),false);
  assert.equal(tryIt(root+'/'+name,'PUT',{type:'notebook',format:'json',content:JSON.parse(bytes(sample))}),true);
  assert.equal(tryIt(root+'/'+name,'PUT',{}),false);const p='/hub/api/users/alice/server';assert.equal(tryIt(p,'DELETE'),false);
  spent.add('stop-alice');assert.equal(tryIt(p,'DELETE'),true);assert.equal(tryIt(p,'DELETE'),false);
});

test('Lab 4.6.4 rename has one contents PATCH and distinct original session path/name PATCHes',()=>{
  const filename='Untitled.ipynb', id='00000000-0000-4000-8000-000000000001';
  const content='/user/alice/api/contents/'+filename, session='/user/alice/api/sessions/';
  const created={path:filename,session:id}, spent=new Set(['rename']);
  for(const order of [['path','name'],['name','path']]){
    const writes=phase.writeFence('alice','install',name,spent,created);
    const send=(p,data)=>writes(new URL(rec.origin+p),'PATCH',JSON.stringify(data));
    assert.equal(send(session+id,{id,path:name}),false);
    assert.equal(send(content,{path:name,type:'notebook'}),false);
    assert.equal(send(content,{path:name}),true);
    for(const data of [{path:name},{id:'wrong',path:name},{id,name,path:name},{id,type:'notebook'},{id,kernel:{name:'python3'}},{id,name:'foreign.ipynb'}])
      assert.equal(send(session+id,data),false);
    assert.equal(send(session+id+'2',{id,path:name}),false);
    for(const field of order){
      const data={id,[field]:name};assert.equal(send(session+id,data),true);assert.equal(send(session+id,data),false);
    }
  }
  const recovery=phase.writeFence('alice','restore',name,spent,created);
  for(const p of [content,session+id])assert.equal(recovery(new URL(rec.origin+p),'PATCH',JSON.stringify({id,path:name})),false);
});

test('armed native form permits its sole main-document submit; recovery cannot enroll or redeem',()=>{
  const g=formGate('restore'), u=new URL(entry);
  assert.equal(g.policy(u,'POST','Document',true),false);g.armLogin('bob',entry);
  assert.equal(g.policy(u,'POST','XHR',true),false);assert.equal(g.policy(u,'POST','Document',false),false);
  assert.equal(g.policy(u,'POST','Document',true),true);assert.equal(g.policy(u,'POST','Document',true),false);g.done();
  assert.throws(()=>g.armMail('bob','inert'));
  for(const path of ['required-action','action-token'])assert.equal(g.policy(new URL('https://auth.p0.home.arpa/realms/p0v3/login-actions/'+path),'GET','Document',true),false);
});

test('direct signed-in denial only; login, blank, errors, unrelated subject or protected text refused',async()=>{
  const target=rec.paths(name).tree;
  function stub(status,role,url,redirect,heading,text,count){
    const frame={}; return {mainFrame:()=>frame,url:()=>url,goto:async()=>({status:()=>status,url:()=>url,request:()=>({redirectedFrom:()=>redirect,frame:()=>frame})}),
      getByRole:(r,{name})=>({waitFor:async()=>assert.ok(r==='heading' && name.test(heading))}),
      locator:l=>({'#login_widget':{getByText:name=>({isVisible:async()=>name===role}),locator:s=>({isVisible:async()=>s==='a[href="/hub/logout"]'})},
        'body':{innerText:async()=>text},'.jp-Notebook':{count:async()=>count}}[l])};
  }
  const good=[403,'bob',target,null,'403 : Forbidden','403 : Forbidden',0]; await phase.denied(stub(...good),'bob',target);
  for(const [i,v] of [[0,503],[1,'alice'],[2,rec.origin+'/hub/login'],[3,{}],[4,''],[5,rec.code],[6,1]]){
    const bad=good.slice();bad[i]=v;await assert.rejects(phase.denied(stub(...bad),'bob',target));
  }
});

test('spent browser phase cannot restart after uncertain first login',async()=>{
  {
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hub-test-'));
    try{
      const packet={phase:'restore',subjects,site,source,sourcePin}; let starts=0;
      const io={intentDirectory:dir,browser:{newContext(){starts++;throw Error('unavailable');}}};
      await assert.rejects(phase.hubPhase(packet,io),/Hub phase uncertain/); assert.equal(starts,1);
      assert.deepEqual(fs.readdirSync(dir).sort(),['hub-restore-begin.intent','hub-restore-login-alice.intent']);
      await assert.rejects(phase.hubPhase(packet,io),/no replay/);assert.equal(starts,1);
      const log=phase.journal(dir,'restore');try{assert.throws(()=>log.claim('start-bob',people));}finally{log.close();}
    }finally{fs.rmSync(dir,{recursive:true,force:true});}
  }
});

test('private verification token routing (not token authentication) is role/recipient/client bound',()=>{
  const iss='https://auth.p0.home.arpa/realms/p0v3', email='bob@p0.home.arpa';
  const link=iss+'/login-actions/action-token?client_id=p0v3-edge&key=x.'+Buffer.from(JSON.stringify({iss,sub:subjects.bob,typ:'verify-email',eml:email})).toString('base64url')+'.x';
  mailLink(link,subjects.bob,email);assert.throws(()=>mailLink(link,subjects.alice,email));assert.throws(()=>mailLink(link,subjects.bob,'alice@p0.home.arpa'));
  assert.throws(()=>mailLink(link.replace('p0v3-edge','account-console'),subjects.bob,email));
});

'use strict';
// Scripted observations only; no Chromium, TLS listener, product or browser pipe.
const {test}=require('node:test'), assert=require('node:assert/strict');
const C=require('./guest_forgejo_contract.cjs'), {phaseBody}=require('./guest_forgejo_phase.cjs');
const {deny,anonymous}=require('./guest_forgejo_ui.cjs');
const fs=require('node:fs'), os=require('node:os'), path=require('node:path');
const original={...C.record('1'.repeat(32)),access:'write',issue:'7',issueId:'230',commentId:'401'};
const base=C.repo(original), grant=base+'/settings/collaboration';
const post=(g,p,b)=>g.policy(new URL(C.origin+p),'POST','Document',true,b);
test('grant is one owner INSTALL form for this private repo and exact collaborator',()=>{
  const g=C.gate('install','owner',original); assert.equal(post(g,grant,''),false); g.arm('collaboration',grant);
  assert.equal(post(g,grant,'collaborator=fjcollab'),true); assert.equal(post(g,grant,'collaborator=fjcollab'),false);
  assert.throws(()=>g.arm('collaboration',grant));
  for(const [phase,role] of [['install','nonmember'],['install','collaborator'],['reboot','owner'],['restore','owner']])
    assert.throws(()=>C.gate(phase,role,original).arm('collaboration',grant));
  for(const body of ['collaborator=fjvisitor','collaborator=fjcollab&collaborator=fjvisitor']){
    const bad=C.gate('install','owner',original); bad.arm('collaboration',grant); assert.equal(post(bad,grant,body),false);
  }
});
test('nonmember, readback and anonymous have no content/admin write path',()=>{
  for(const phase of ['install','reboot','restore']) for(const role of ['owner','collaborator','nonmember','anonymous']) {
    const g=C.gate(phase,role,original);
    assert.equal(post(g,'/api/v1/admin/users',''),false); assert.equal(post(g,base+'/issues/7/comments','content='+original.comment),false);
    assert.equal(g.policy(new URL('https://forgejo.datamancy.net/user/login'),'GET','Document',true),false);
    assert.equal(g.policy(new URL(C.origin+'/admin'),'GET','Document',true),false);
    if(role==='anonymous') assert.throws(()=>g.arm('login',C.login));
    if(phase!=='install') assert.throws(()=>g.arm(role+'-password',C.rotate));
  }
  const g=C.gate('install','collaborator',original); g.arm('comment',base+'/issues/7/comments');
  assert.equal(post(g,base+'/issues/7/comments',new URLSearchParams({content:original.comment}).toString()),true);
});
test('one-use ordered journal survives loss of acknowledgement',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'forgejo-control-')); fs.chmodSync(dir,0o700);
  try {
    let j=C.installJournal(dir); assert.throws(()=>j.spend('collaboration'));
    for(const label of ['owner-password','repository','issue','collaboration']) j.spend(label);
    assert.throws(()=>j.spend('collaboration')); j.close(); j=C.installJournal(dir);
    try {assert.throws(()=>j.spend('owner-password'),{code:'EEXIST'});} finally {j.close();}
  } finally {fs.rmSync(dir,{recursive:true});}
});
function simulation(phase='restore',changes={}) {
  const calls=[], visit=async(role,r,fn)=>{calls.push(role); return fn(role,{});};
  const screens={privateRepo:async()=>{},read:async()=>({issueId:'230',commentId:'401'}),
    membership:async(p,r,g,spend)=>{if(spend)spend('collaboration'); return 'write';},
    create:async(p,r,g,spend)=>{spend('repository');spend('issue');r.issue='7';},comment:async(p,r,g,spend)=>spend('comment'),
    deny:async()=>calls.push('authenticated-refusal'),anonymous:async()=>calls.push('login-boundary'),...changes};
  const params={phase,visit,original:phase==='install'?null:original,pin:phase==='install'?null:C.digest(original),
    spend:phase==='install'?s=>calls.push(s):null}; return {params,screens,calls};
}
test('read original issue + comment for both authorized people on both read-only phases',async()=>{
  for(const phase of ['install','reboot','restore']) {
    const {params,screens,calls}=simulation(phase); const result=await phaseBody(params,screens);
    assert.equal(C.digest(result.record),result.pin); if(phase!=='install')assert.deepEqual(result.record,original);
    assert.deepEqual(calls,phase==='install'?['owner','repository','issue','collaboration','collaborator','comment','nonmember','authenticated-refusal','anonymous','login-boundary']:
      ['owner','collaborator','nonmember','authenticated-refusal','anonymous','login-boundary']);
  }
});
test('wrong original or recreated comment ID refused even with identical text',async()=>{
  const {params,screens}=simulation('restore',{read:async()=>({issueId:'230',commentId:'402'})});
  await assert.rejects(phaseBody(params,screens));
  await assert.rejects(phaseBody({...params,original:{...original,commentId:'402'}},screens));
  await assert.rejects(phaseBody({...params,spend:()=>{}},screens));
  await assert.rejects(phaseBody(params,{...screens,membership:async()=>'admin'}));
  await assert.rejects(phaseBody(params,{...screens,membership:async()=>'read'}));
  assert.throws(()=>C.digest({...original,owner:'p0v3-bootstrap'})); assert.throws(()=>C.digest({...original,issueId:true}));
});
function pageFor({anon=false,status=anon?200:404,text='Page Not Found',loginPath=C.login,actor=C.actors.nonmember,via=302}={}) {
  const page={url(){return this.current;},mainFrame(){return page;},async goto(target){
    const settings=target===C.origin+C.account, redirect=anon&&!settings;
    this.current=redirect?C.origin+loginPath:target; const req={method:()=>'GET',url:()=>target,redirectedFrom:()=>null,
      frame:()=>page,response:async()=>({status:()=>via})};
    return {url:()=>page.current,frame:()=>page,status:()=>settings?200:status,request:()=>({...req,redirectedFrom:()=>redirect?req:null})};
  },locator(){return {innerText:async()=>text,count:async()=>0,waitFor:async()=>{}};},getByText(t){assert.equal(t,actor+'@localhost.invalid');
    return {filter:()=>({first:()=>({waitFor:async()=>{}})})};}};
  return page;
}
test('redirect/login, generic error, leaked comment and expired/wrong actor cannot stand in for denial',async()=>{
  await deny(pageFor(),original); await anonymous(pageFor({anon:true}),original);
  for(const arg of [{anon:true},{status:200},{text:'unavailable'},{text:'Not Found '+original.comment},{actor:'fjowner'}])
    await assert.rejects(deny(pageFor(arg),original));
  for(const arg of [{},{anon:true,via:500},{anon:true,loginPath:'/install'},{anon:true,text:original.body}])
    await assert.rejects(anonymous(pageFor(arg),original));
});

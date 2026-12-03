'use strict';
// All pages/responses below are in memory. No Chromium, file custody, sockets or receipts.
const test=require('node:test'), assert=require('node:assert/strict'), {createHash}=require('node:crypto');
const C=require('./guest_alertmanager_contract.cjs');
const {actorGate,observeDetail,verifySession,loginForm,silencePhase,loginFactors}=require('./guest_alertmanager_phase.cjs');
const siteId='10000000-0000-4000-8000-000000000001', id='20000000-0000-4000-8000-000000000001';
const actors={operator:{login:'operator1',subject:'30000000-0000-4000-8000-000000000001',email:'operator1@p0.invalid',firstUseSha256:'a'.repeat(64)},
  excluded:{login:'visitor1',subject:'30000000-0000-4000-8000-000000000002',email:'visitor1@p0.home.arpa',firstUseSha256:'b'.repeat(64)}};
const value='0123456789abcdef', match={name:'case',value,isRegex:false,isEqual:true};
const w={kind:'alertmanager-original-silence',siteId,operatorSubject:actors.operator.subject,silenceId:id,
  silenceCreatedBy:'p0v3-qualification',silenceComment:'Original private synthetic-only qualification '+value,
  silenceStartedAt:'2020-01-01T00:00:00Z',silenceEndsAt:'2100-01-01T00:00:00Z',silenceMatchers:[match]};
const bytes=Buffer.from(JSON.stringify(w)), sha=x=>createHash('sha256').update(x).digest('hex');
const install={phase:'install',siteId,actors,witnessBytes:bytes,expectedSha256:sha(bytes),originalPin:null};
const row={id,createdBy:w.silenceCreatedBy,comment:w.silenceComment,startsAt:w.silenceStartedAt,endsAt:w.silenceEndsAt,matchers:[match],status:{state:'active'}};
const rendered=w.silenceComment+'\ncase = "'+value+'"';
const frame={}, cb=C.EDGE+'/oauth2/callback', issuer=C.AUTH+'/realms/p0v3';
const auth=issuer+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:cb,
  response_type:'code',scope:'openid profile email groups',state:'state',code_challenge_method:'S256',code_challenge:'a'.repeat(43)});
function document(url,status,{from=null,headers={}}={}) {
  const req={method:()=>'GET',url:()=>url,frame:()=>frame,isNavigationRequest:()=>true,redirectedFrom:()=>from};
  const r={url:()=>url,status:()=>status,request:()=>req,frame:()=>frame,fromServiceWorker:()=>false,
    headerValue:async k=>headers[k]?.[0]??null,headerValues:async k=>headers[k]??[]};
  req.response=async()=>r; return r;
}
const identityHeaders=(a,groups=[])=>({'x-auth-request-user':[a.subject],'x-auth-request-email':[a.email],
  'x-auth-request-preferred-username':[a.login],'x-auth-request-groups':groups});
function navPage(response) { return {mainFrame:()=>frame,goto:async()=>response}; }

test('all phases pin the same independent witness, site and distinct original subjects before browser access',async()=>{
  const {pin}=C.bind(install);
  for (const phase of ['reboot','restore']) {
    assert.equal(C.bind({...install,phase,originalPin:pin}).pin,pin);
    for (const change of [{originalPin:null},{expectedSha256:'a'.repeat(64)},{siteId:id},
      {actors:{...actors,excluded:actors.operator}},{actors:{...actors,excluded:{...actors.excluded,subject:id}}},
      {actors:{...actors,excluded:{...actors.excluded,firstUseSha256:'c'.repeat(64)}}}])
      assert.throws(()=>C.bind({...install,phase,originalPin:pin,...change}));
    const replacement=Buffer.from(JSON.stringify({...w,silenceId:siteId}));
    assert.throws(()=>C.bind({...install,phase,originalPin:pin,witnessBytes:replacement,expectedSha256:sha(replacement)}));
  }
  await assert.rejects(silencePhase({...install,browser:{contexts:()=>[{}]},journal(){},originalFactor(){}}));
});

test('recovery login exclusively spends its intent before factor custody; failures cannot retry',async()=>{
  const calls=[], take=loginFactors('restore',async key=>{calls.push(key); if(key.endsWith('otp')) throw Error('prior intent');},
    async(_,slot)=>{calls.push('read '+slot); return null;});
  await take('excluded','enrolled-password'); await assert.rejects(take('excluded','enrolled-password'));
  await assert.rejects(take('excluded','original-otp')); await assert.rejects(take('excluded','original-otp'));
  await assert.rejects(take('excluded','enroll-totp')); await assert.rejects(take('anonymous','enrolled-password'));
  assert.deepEqual(calls,['restore-excluded-enrolled-password','read enrolled-password','restore-excluded-original-otp']);
});

test('operator sees detail + independent matcher and API original; list, comment-only, changed API are rejected',async()=>{
  const page=(url,text,record)=>({...navPage(document(C.HOME,200)),url:()=>url,
    getByText(comment,options){assert.equal(comment,w.silenceComment);assert.equal(options.exact,true);return {first:()=>({waitFor:async()=>{}})};},
    locator:sel=>({evaluate:async()=>text,evaluateAll:async()=>{assert.equal(sel,'.form-group.row:visible');return {ID:id,'Created by':row.createdBy,
      Comment:row.comment,Matchers:'case="'+value+'"'};}}),evaluate:async(_,args)=>{assert.equal(args.path,'/api/v2/silence/'+id);return record;}});
  await observeDetail(page(C.detail(w),rendered,row),'operator',w);
  for (const [u,text,record] of [[C.HOME+'#/silences',rendered,row],[C.detail(w),w.silenceComment,row],
    [C.detail(w),w.silenceComment+'\ncase!="'+value+'"',row],[C.detail(w),rendered,{...row,id:siteId}],
    [C.detail(w),rendered,{...row,status:{state:'expired'}}],[C.detail(w),rendered,{...row,matchers:[{...match,isEqual:1}]}]])
    await assert.rejects(observeDetail(page(u,text,record),'operator',w));
});

test('same-page auth-only read binds exact subject and group set; a role label or stale 401 is not a session',async()=>{
  for(const [role,groups] of [['operator',['operators,users']],['excluded',[]]]) {
    const a=actors[role], h=identityHeaders(a,groups), read=(status,headers)=>{
      let bound=false;
      return verifySession(navPage(document(C.SESSION,status,{headers})),role,a,{bound(){bound=true;}}).then(()=>assert.ok(bound));
    };
    await read(202,h);
    for(const [s,headers] of [[401,h],[403,h],[202,identityHeaders(actors[role==='operator'?'excluded':'operator'],groups)],
      [202,identityHeaders(a,['admins,operators,users'])],[202,{...h,'x-auth-request-user':[a.subject,a.subject]}]])
      await assert.rejects(read(s,headers));
  }
});

test('excluded needs direct product 403 with no original markers, not 200/401/issuer redirect',async()=>{
  const page=(r,text,url=C.detail(w))=>({...navPage(r),url:()=>url,locator:()=>({evaluate:async()=>text})});
  await observeDetail(page(document(C.HOME,403),'Forbidden'),'excluded',w);
  for(const [r,text,url] of [[document(C.HOME,200),'Forbidden'],[document(C.HOME,401),'Sign in'],
    [document(auth,200),'Sign in',auth],[document(C.HOME,403),id],[document(C.HOME,403),value],[document(C.HOME,403),w.silenceCreatedBy],
    [document(C.HOME,403,{from:document(auth,302).request()}),'Forbidden']])
    await assert.rejects(observeDetail(page(r,text,url),'excluded',w));
});

test('anonymous requires a real issuer login form reached by redirect from the protected root',async()=>{
  const denied=document(C.HOME,302,{headers:{location:[auth]}});
  const form={waitFor:async()=>{},evaluate:async()=>issuer+'/login-actions/authenticate?client_id=p0v3-edge&tab_id=t&execution=e&session_code=c',
    locator:()=>({inputValue:async()=>''})};
  const page=r=>({...navPage(r),url:()=>auth,locator:()=>form});
  await loginForm(page(document(auth,200,{from:denied.request()})),C.detail(w));
  await assert.rejects(loginForm(page(document(auth,200)),C.detail(w)));
  await assert.rejects(loginForm(page(document(auth,200,{from:document(C.HOME,200).request()})),C.detail(w)));
});

test('per-hop guard: two armed issuer forms then bound session; no product POST, anonymous callback or alert API',()=>{
  const callback=cb+'?code=ok&state=state', form=issuer+'/login-actions/authenticate?client_id=p0v3-edge&tab_id=t&session_code=c&execution=';
  for(const role of ['operator','excluded','anonymous']) {
    const g=actorGate(role,w), go=(url,m='GET',type='Document')=>g.policy(new URL(url),m,type,true);
    assert.ok(go(C.HOME)); assert.ok(go(auth)); assert.ok(!go(callback));
    if(role==='anonymous') {
      assert.throws(()=>g.arm(form+'e')); assert.ok(!go(C.SESSION)); g.done();
      assert.ok(!go(form+'e','POST')); assert.throws(()=>g.done()); continue;
    }
    for(const e of ['password','otp']) {g.arm(form+e); assert.ok(go(form+e,'POST'));}
    assert.ok(!go(callback+'0')); assert.ok(go(callback)); assert.ok(go(C.HOME));
    assert.ok(!go(C.APP+'/api/v2/silence/'+id,'GET','Fetch')); assert.ok(go(C.SESSION)); g.bound();
    assert.ok(go(C.HOME)); assert.equal(go(C.APP+'/api/v2/silence/'+id,'GET','Fetch'),role==='operator');
    for(const path of ['/api/v2/alerts','/api/v2/silence/'+siteId]) assert.ok(!go(C.APP+path,'GET','Fetch'));
    g.done();
    for(const m of ['POST','PUT','PATCH','DELETE']) assert.ok(!go(C.APP+'/api/v2/silences',m,'Fetch'));
    assert.ok(!go(form+'otp','POST')); assert.throws(()=>g.done());
  }
});

'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{createHash}=require('node:crypto');
const C=require('./guest_prometheus_contract.cjs'),{readResource,checkIssuer}=require('./guest_prometheus_phase.cjs');
const vm=require('node:vm');
const {SERIES,expression}=require('./guest_prometheus_history.cjs');
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const a=i=>'00000000-0000-4000-8000-00000000000'+i;
const actors={operator:{login:'labowner',subject:a(1),email:'labowner@p0.invalid'},
  excluded:{login:'metricsvisitor',subject:a(2),email:'metricsvisitor@p0.home.arpa'}};
const first={phase:'first-use',actors,site:a(3),caseIntent:'a'.repeat(64),phaseIntent:'b'.repeat(64),ownerEnrollmentPin:'c'.repeat(64),
  trustPin:'d'.repeat(64),original:null,installOraclePin:null,journal:()=>{}};
const end=1800000000, samples=[[end-30,String(end-60)],[end-15,String(end-60)]];
const original={binding:C.inputs(first),installIntent:first.phaseIntent,
  window:{end,samples,series:SERIES,sha256:hash([C.ORIGIN,expression(end),samples])}};
const recover={...first,phase:'restore',phaseIntent:'f'.repeat(64),journal:null,original,installOraclePin:C.oraclePin(original)};

test('held v2 install window, site, owner enrollment, distinct people and TLS projection are inseparable',()=>{
  for(const phase of ['reboot','restore']) assert.equal(C.inputs({...recover,phase}),original.binding);
  for(const bad of [{site:a(4)},{caseIntent:recover.trustPin},{ownerEnrollmentPin:recover.trustPin},{trustPin:recover.caseIntent},
    {actors:{...actors,excluded:{...actors.excluded,subject:a(4)}}},{actors:{...actors,excluded:{...actors.excluded,subject:a(1)}}},
    {original:null},{original:{...original,window:{...original.window,end:end+15}}},{original:{...original,window:{...original.window,samples:[]}}},
    {journal:()=>{}},{installOraclePin:first.caseIntent},{phaseIntent:first.phaseIntent}]) assert.throws(()=>C.inputs({...recover,...bad}));
  assert.throws(()=>C.inputs({...first,original}));
});
const login=C.ISSUER+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:C.EDGE+'/oauth2/callback',
  state:'one-use',response_type:'code',scope:'openid profile email groups',code_challenge:'a'.repeat(43),code_challenge_method:'S256'});
const form=C.ISSUER+'/login-actions/authenticate?client_id=p0v3-edge&execution=test&tab_id=test&session_code=one';
const h=(actor,groups)=>({user:actor?[actor.subject]:[],'preferred-username':actor?[actor.login]:[],email:actor?[actor.email]:[],groups});
function edge(role) {
  const g=C.gate(role,null,null),p=(url,m='GET',type='Document',body)=>g.policy(new URL(url),m,type,true,body);
  assert.ok(p(C.ENTRY));assert.ok(p(login));
  if(role!=='visitor') {
    for(const action of [form,form+'2']) {g.edgeForm(action);assert.ok(p(action,'POST'));}
    assert.ok(p(C.EDGE+'/oauth2/callback?code=test&state=one-use'));assert.ok(p(C.ENTRY));
  }
  g.checkGateway();assert.ok(p(C.SESSION));return [g,p];
}
test('independent gateway match required before a direct resource read; visitor cannot sign in',()=>{
  for(const role of C.roles) {
    const [g,p]=edge(role);g.checked(actors[role],202,h(actors[role],role==='operator'?['operators,users']:[]));assert.ok(p(C.ENTRY));
    assert.equal(p(C.ORIGIN+'/api/v1/admin/tsdb/delete_series','POST','Fetch'),false);
  }
  const [g,p]=edge('visitor');g.checked(null,401,h(null,[]));g.done();assert.equal(p(C.ENTRY),false);assert.throws(()=>g.edgeForm(form));
  for(const [role,actor,status,headers] of [['excluded',actors.excluded,401,h(null,[])],['excluded',actors.excluded,202,h(actors.operator,[])],
    ['excluded',actors.excluded,202,h(actors.excluded,['operators'])],['operator',actors.operator,202,h(actors.operator,['admins'])],
    ['visitor',null,401,h(actors.excluded,[])]]) assert.throws(()=>edge(role)[0].checked(actor,status,headers));
});
test('only the operator can execute the anchored query once; no query_range or current time substitute',()=>{
  const [g,p]=edge('operator');g.checked(actors.operator,202,h(actors.operator,['operators,users']));assert.ok(p(C.ENTRY));g.history(end);
  const u=C.ORIGIN+'/api/v1/query',body=new URLSearchParams({query:expression(end)}).toString();
  assert.equal(p(u+'?query='+encodeURIComponent(SERIES),'GET','Fetch'),false);
  assert.equal(p(u+'_range?'+body,'GET','Fetch'),false);
  assert.ok(p(u,'POST','Fetch',body));assert.equal(p(u+'?'+body,'GET','Fetch'),false);
  const [x]=edge('excluded');assert.throws(()=>x.history(end));
});
test('signed-in negative must be the exact direct resource 403 without historical content',async()=>{
  const fake=(status,changed={})=>{const frame={},page={mainFrame:()=>frame,url:()=>C.ENTRY,locator:()=>({count:()=>0})};
    page.goto=async()=>({url:()=>C.ENTRY,status:()=>status,fromServiceWorker:()=>false,text:()=>'',
      request:()=>({isNavigationRequest:()=>true,frame:()=>frame,method:()=>'GET',redirectedFrom:()=>null}),...changed});return page;};
  await readResource(fake(403),{},'excluded',false,null);
  for(const p of [fake(401),fake(200),fake(403,{url:()=>login}),fake(403,{text:()=>SERIES}),fake(403,{fromServiceWorker:()=>true})])
    await assert.rejects(readResource(p,{},'excluded',false,null));
});
test('issuer UserInfo must confirm this excluded subject and stored verified email; callback is not proof',async()=>{
  const actor=actors.excluded,account=C.ISSUER+'/account/',frame={},tok='unit-only'.repeat(3);
  const info={sub:actor.subject,preferred_username:actor.login,email:actor.email,email_verified:true};
  function page(data) { return {mainFrame:()=>frame,goto:async url=>assert.equal(url,account),waitForURL:async f=>assert.ok(f(new URL(account))),
    waitForResponse:async f=>{const r={url:()=>C.ISSUER+'/protocol/openid-connect/token',frame:()=>frame,status:()=>200,
      request:()=>({method:()=>'POST',redirectedFrom:()=>null}),fromServiceWorker:()=>false,json:()=>({token_type:'bearer',access_token:tok})};
      assert.ok(f(r));return r;},evaluate:(fn,arg)=>vm.runInNewContext(`(${fn})(arg)`,{arg,location:new URL(account),fetch:async (url,opts)=>{
        assert.equal(url,C.USERINFO);assert.equal(opts.headers.Authorization,'Bearer '+tok);assert.equal(opts.redirect,'error');
        return {status:200,url,json:()=>data};}})}; }
  const g={issuer(){},userinfo(){}};
  await checkIssuer(page(info),g,actor);
  const {email_verified,...missing}=info;
  await assert.rejects(checkIssuer(page(missing),g,actor));
  for(const bad of [{email_verified:false},{email_verified:'true'},{sub:actors.operator.subject},{email:actors.operator.email},{preferred_username:'other'}])
    await assert.rejects(checkIssuer(page({...info,...bad}),g,actor));
});

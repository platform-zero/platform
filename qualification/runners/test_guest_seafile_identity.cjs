'use strict';
// No browser/network. Exercise the same per-hop gates as the native UI worker.
const test = require('node:test'), a = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {EventEmitter}=require('node:events');
const {enrollment,consoleReadback,observeMailReturn,guardOriginalMailSession} = require('./guest_seafile_identity.cjs');
const C = require('./guest_seafile_contract.cjs');
const issuer = C.AUTH+'/realms/p0v3', oidc = issuer+'/protocol/openid-connect/', account = issuer+'/account/';
const req = (path,fields) => path+'?'+new URLSearchParams(fields);
const fields = {client_id:'p0v3-edge',tab_id:'tab',session_code:'session'};
const action = exec => req(issuer+'/login-actions/required-action',{...fields,execution:exec});
const token = req(issuer+'/login-actions/action-token',{client_id:'p0v3-edge',key:'part.fixture.end',tab_id:'tab'});
const form = req(issuer+'/login-actions/authenticate',{...fields,execution:'execution'});
const auth = req(oidc+'auth',{client_id:'p0v3-edge',scope:'openid email groups profile',redirect_uri:C.CALLBACK,
  response_type:'code',code_challenge_method:'S256',code_challenge:'x'.repeat(43),state:'original'});
const callback = req(C.CALLBACK,{state:'original',code:'code'});
const update = action('UPDATE_PASSWORD'), enroll = action('CONFIGURE_TOTP'), verify = action('VERIFY_EMAIL');

test('both realm action orders; same original tab and exact single-use link before gateway callback',()=>{
  for (const flow of [[enroll,update],[update,enroll]]) {
    const setup = enrollment(), g = C.actorGate('reader','install',C.LOGIN,'reader@p0.home.arpa',setup);
    const p = (s,m='GET')=>g.policy(new URL(s),m,'Document',true);
    a.ok(p(C.LOGIN)); a.equal(p(auth.replace('S256','plain')),false); a.ok(p(auth));
    g.edgeForm(form); a.ok(p(form,'POST')); a.equal(p(callback),false); a.equal(p(verify),false);
    a.throws(()=>setup.link(token)); a.throws(()=>setup.bindTab('other'));
    for (const url of flow) {
      const exec = new URL(url).searchParams.get('execution');
      a.throws(()=>setup.arm(url.replace('tab_id=tab','tab_id=other'),exec));
      a.throws(()=>setup.arm(url+'&execution='+exec,exec));
      a.ok(p(url)); a.equal(p(url),false);
      if (url===enroll) {
        const manual=url+'&mode=manual'; a.equal(p(manual),false); setup.manual(manual); a.ok(p(manual)); a.equal(p(manual),false);
      }
      setup.arm(url,exec); a.ok(p(url,'POST')); a.throws(()=>setup.arm(url,exec));
    }
    a.ok(p(verify)); a.equal(p(verify),false); a.equal(p(verify+'&resend=true'),false);
    for (const bad of [token.replace('edge','wiki'),token.replace('tab_id=tab','tab_id=other'),token.replace('&tab_id=tab',''),
      token+'&tab_id=tab',token+'&key=two',token+'&execution=VERIFY_EMAIL',token+'&client_data=',token+'&auth_session_id=fixture',
      token+'&redirect_uri='+C.FILES,token.replace(C.AUTH,C.EDGE)]) a.throws(()=>setup.link(bad));
    a.equal(p(callback),false); a.equal(p(token),false); setup.link(token); a.ok(p(token)); a.equal(p(token),false);
    const finish = req(issuer+'/login-actions/required-action',{client_id:'p0v3-edge',tab_id:'tab',client_data:'data'});
    a.equal(p(finish.replace('tab_id=tab','tab_id=other')),false);
    a.equal(p(finish+'&execution=VERIFY_EMAIL'),false);
    a.ok(p(finish)); a.equal(p(finish),false);
    a.equal(p(callback.replace('original','changed')),false); a.ok(p(callback)); a.ok(p(C.LOGIN));
    g.checkGateway(); a.ok(p(C.SESSION)); const actor={login:'reader',email:'reader@p0.home.arpa',subject:'subject'};
    g.checked(actor,202,{user:['subject'],'preferred-username':['reader'],email:[actor.email],groups:['files-web']});
    g.identityBound(); a.throws(()=>g.nativeForm(C.LOGIN)); a.equal(p(C.LOGIN),false);
  }
});

test('original issuer cookie is scoped to the action path and rechecked without exporting data',async()=>{
  const cookie={name:'AUTH_SESSION_ID',value:'fixture-cookie',domain:new URL(C.AUTH).hostname,path:'/realms/p0v3/',
    httpOnly:true,secure:true,sameSite:'None'};
  let rows=[cookie],current=verify,move=false;
  const context={cookies:async url=>{a.equal(url,issuer+'/login-actions/action-token');if(move)current=account;return rows;}};
  const page={url:()=>current,context:()=>context};
  const arm=await guardOriginalMailSession(page,verify);
  a.equal(await arm(),undefined);
  rows=[];
  await a.rejects(arm(),{message:'seafile-identity-mail-session-absent'});
  await a.rejects(guardOriginalMailSession(page,verify),{message:'seafile-identity-mail-session-absent'});
  for(const invalid of [[cookie,cookie],[{...cookie,path:'/'}],[{...cookie,secure:false}],
    [{...cookie,domain:'.'+cookie.domain}],[{...cookie,httpOnly:false}],[{...cookie,sameSite:'Lax'}]]) {
    rows=invalid;
    await a.rejects(guardOriginalMailSession(page,verify),{message:'seafile-identity-mail-session-unbound'});
  }
  rows=[{...cookie,value:'substituted-fixture-cookie'}];
  await a.rejects(arm(),{message:'seafile-identity-mail-session-unbound'});
  rows=[cookie];move=true;
  await a.rejects(arm(),{message:'seafile-identity-mail-session-unbound'});
});

test('recovery cannot arm enrollment, get verification or spend a mail token',()=>{
  for (const phase of ['reboot','restore']) {
    a.throws(()=>C.actorGate('owner',phase,C.LOGIN,'reader@p0.home.arpa',enrollment()));
    const g=C.actorGate('outsider',phase,C.LOGIN,'reader@p0.home.arpa');
    const p=(s,m='GET')=>g.policy(new URL(s),m,'Document',true);
    a.ok(p(C.LOGIN));a.ok(p(auth));g.edgeForm(form);a.ok(p(form,'POST'));
    for (const u of [update,enroll,enroll+'&mode=manual',verify,token]) {
      a.equal(p(u),false);a.throws(()=>g.edgeForm(u));a.equal(p(u,'POST'),false);
    }
    a.equal(p(callback),false); a.throws(()=>g.identityBound());
  }
});

test('mail diagnostics only count exact main-frame hops and never expose URLs or errors',async()=>{
  const page=new EventEmitter(), frame={}; page.mainFrame=()=>frame;
  const setup={continuation:url=>url===verify}, g={callback:url=>url.href===callback};
  const request=(url,from=null,f=frame,m='GET')=>({url:()=>url,method:()=>m,frame:()=>f,
    redirectedFrom:()=>from,isNavigationRequest:()=>true});
  const original=request(token), intermediate=request(verify,original), cb=request(callback,intermediate);
  const reply=r=>page.emit('response',{request:()=>r,fromServiceWorker:()=>false});
  const begin=()=>page.emit('request',original);
  for(const [events,label] of [[()=>{reply(request(token,null,{}));reply(request(callback));},'mail-not-requested'],
    [begin,'mail-no-response'],[()=>{begin();reply(original);},'mail-issuer-response'],
    [()=>reply(intermediate),'mail-continuation'],[()=>reply(cb),'mail-callback'],
    [()=>reply(request(C.LOGIN,cb)),'mail-return']]){
    await a.rejects(observeMailReturn(page,g,setup,token,async()=>{events();throw Error(token);}),
      {message:'seafile-identity-'+label});
    a.equal(page.listenerCount('request'),0); a.equal(page.listenerCount('response'),0);
  }
  a.equal(await observeMailReturn(page,g,setup,token,async()=>cb),cb);
});

test('the native fresh-session screen is a fixed stop, never another action or completed return',async()=>{
  for(const input of [{},{status:302},{otherDocument:true},{hidden:true},{foreignFrame:true},{worker:true}]) {
    const page=new EventEmitter(),frame={};
    page.mainFrame=()=>frame;
    page.url=()=>input.otherDocument?verify:token;
    page.locator=selector=>{a.equal(selector,'#kc-info-message');return {isVisible:async()=>!input.hidden};};
    page.getByRole=(role,opts)=>{a.equal(role,'heading');a.deepEqual(opts,{name:'Email address validation',exact:true});
      return {isVisible:async()=>true};};
    const r={method:()=> 'GET',frame:()=>input.foreignFrame?{}:frame,url:()=>token,
      isNavigationRequest:()=>true,redirectedFrom:()=>null};
    const label=input.foreignFrame||input.worker?'mail-not-requested':Object.keys(input).length===0?
      'mail-confirmation-required':'mail-issuer-response';
    await a.rejects(observeMailReturn(page,{},{},token,async()=>{
      page.emit('response',{request:()=>r,fromServiceWorker:()=>!!input.worker,status:()=>input.status??200});
      throw Error(token);
    }),{message:'seafile-identity-'+label});
    a.equal(page.listenerCount('request')+page.listenerCount('response'),0);
  }
});

test('issuer readback is an independent SSO; no edge-code reuse, second login, or profile role',()=>{
  const flow=consoleReadback(), p=(s,m='GET',type='Document',body)=>flow.policy(new URL(s),m,type,true,body);
  a.throws(()=>flow.done()); a.ok(p(account)); a.equal(p(auth),false);
  const verifier='v'.repeat(64), challenge=createHash('sha256').update(verifier).digest('base64url');
  const clientAuth=req(oidc+'auth',{client_id:'account-console',redirect_uri:account,response_type:'code',
    response_mode:'query',state:'account-state',code_challenge_method:'S256',code_challenge:challenge});
  a.ok(p(clientAuth)); a.equal(p(account+'?state=original&code=code'),false); a.ok(p(account+'?state=account-state&code=account-code'));
  a.equal(p(account+'?userProfileMetadata=true'),false);
  const body=new URLSearchParams({grant_type:'authorization_code',client_id:'account-console',redirect_uri:account,code:'account-code',code_verifier:verifier}).toString();
  a.ok(p(oidc+'token','POST','Fetch',body));flow.done();a.equal(p(oidc+'token','POST','Fetch',body),false);a.throws(()=>flow.done());
});

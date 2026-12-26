'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {issuer,returningStep}=require('./browser.cjs');
const handoff=require('./phone-state.cjs');

function setup(t){
  const before=process.env.PW_SITE;
  const site=fs.mkdtempSync(path.join(os.tmpdir(),'phone-handoff-'));
  process.env.PW_SITE=site;
  t.after(()=>{
    if(before===undefined)delete process.env.PW_SITE;else process.env.PW_SITE=before;
    fs.rmSync(site,{recursive:true});
  });
  return {site,state:{user:'synthetic',password:'returning',secret:'ABCDABCDABCDABCD',lastCode:'000000'}};
}
function otpPage(input,clicks){
  const locator=s=>({first(){return this;},filter(){return this;},locator,
    isVisible:async()=>s==='input[name=otp]',fill:async value=>input.push(value),
    evaluate:async action=>action({click(){clicks.push('phone');}}),click:async()=>clicks.push('web')});
  const frame={};
  return {url:()=>issuer+'/realms/p0v3/login-actions/authenticate',locator,getByText:()=>locator('verify'),
    mainFrame:()=>frame,waitForEvent:async(event,match)=>{
      assert.equal(event,'framenavigated');assert(!match({}));assert(match(frame));
    }};
}

test('Seahub entry refusal terminates before credentials, polling or retry',async()=>{
  const {session}=require('./browser.cjs');
  for(const code of [403,500,503,null]){
    let calls=0;
    const page={on(){},setDefaultTimeout(){},setDefaultNavigationTimeout(){},
      goto:async()=>{calls++;return code&&{status:()=>code};}};
    const context={route:async()=>{},newPage:async()=>page};
    await assert.rejects(session({newContext:async()=>context},'owner',{}),/application entry refused/);
    assert.equal(calls,1);
  }
});

test('Seahub direct login requires the original document POST and a committed redirect',async()=>{
  const {nativeLogin,files}=require('./browser.cjs');
  const url=files+'/accounts/login/?next=%2F',frame={};
  for(const mode of ['accepted','action','get','frame','url','rejected','uncertain','missing']){
    let clicks=0,fields=0,armed,redirect=false;
    const form={
      evaluate:async(fn,href)=>fn({isConnected:true,method:'post',action:mode==='action'?files+'/other':url},href),
      locator:selector=>({fill:async()=>{fields++;},click:async()=>{
        assert.equal(selector,'button[type=submit]');assert(armed);clicks++;
        if(mode==='uncertain')throw Error('uncertain');
        const response={url:()=>mode==='url'?files+'/accounts/login/':url,status:()=>mode==='rejected'?200:302,
          request:()=>({method:()=>mode==='get'?'GET':'POST',isNavigationRequest:()=>true,frame:()=>mode==='frame'?{}:frame})};
        armed(response);
      }}),
    };
    const page={url:()=>url,mainFrame:()=>frame,locator:()=>form,
      waitForResponse:predicate=>new Promise((resolve,reject)=>{armed=r=>predicate(r)?resolve(r):reject(Error('missing'));}),
      waitForURL:async predicate=>{
        assert(!predicate(new URL(url)));assert(!predicate(new URL('https://other.invalid/my-libs/')));
        if(mode==='missing')throw Error('uncommitted');
        assert(predicate(new URL(files+'/my-libs/')));redirect=true;
      }};
    const login=nativeLogin(page,{user:'test',password:'fixture'});
    if(mode==='accepted')await login;else await assert.rejects(login);
    assert.equal(fields,mode==='action'?0:2);assert.equal(clicks,mode==='action'?0:1);
    assert.equal(redirect,mode==='accepted');
  }
});

test('Seahub grants cannot confuse browser and phone recipients',()=>{
  const {recipientLabel}=require('./grant.cjs');
  for(const name of ['filesreader','phonefilesreader']){
    const label=recipientLabel(name+'@example.invalid');
    assert(label.test(name+' <'+name+'@example.invalid>'));
    for(const other of ['old'+name,name+'2',name+'-test','other.'+name,'other+'+name])assert(!label.test(other));
  }
  assert(!recipientLabel('filesreader@example.invalid').test('phonefilesreader'));
});

test('SeaDroid binds its S256 authorization to one matching callback',()=>{
  const {exchange}=require('./phone-sso.cjs');
  const {files}=require('../../journey_core/routes.cjs');
  const query={client_id:'seafile-web',code_challenge_method:'S256',code_challenge:'test',
    redirect_uri:files+'/oauth/callback/',nonce:'nonce',state:'original'};
  function setup(changes={},extra=''){
    const page=new (require('node:events').EventEmitter)();
    page.url=()=>issuer+'/realms/p0v3/protocol/openid-connect/auth?'+new URLSearchParams({...query,...changes})+extra;
    const flow=exchange(page);flow.authorize();assert(flow.ready());
    return (params,status=302)=>{
      page.emit('response',{url:()=>files+'/oauth/callback/?'+params,status:()=>status});
      return flow.returned();
    };
  }
  for(const key of Object.keys(query))assert.throws(()=>setup({[key]:''}));
  assert.throws(()=>setup({code_challenge_method:'plain'}));
  assert.throws(()=>setup({},'&state=other'));
  for(const params of ['state=original','state=other&code=test','state=original&code=test&error=refused',
                       'state=original&code=test&state=other'])assert(!setup()(params));
  assert(!setup()('state=original&code=test',403));
  assert(setup()('state=original&code=test'));
});

test('independent browser waits out the phone code, then submits once',async t=>{
  const {site,state}=setup(t),input=[],clicks=[];
  let now=1800000000000;
  t.mock.method(Date,'now',()=>now);
  handoff.offer('outsider',state);
  const phone=handoff.phone('outsider');
  assert.throws(()=>handoff.phone('outsider'));
  const {issuerForm}=require('../../journey_core/phone-tab.cjs');
  const tab=otpPage(input,clicks),marks=[],mark=s=>marks.push(s);
  const redirected={...tab,locator:()=>({isVisible:async()=>true}),context:()=>{
    throw Error('issuer TLS not established');
  }};
  await assert.rejects(issuerForm(redirected,phone,()=>{}),/issuer TLS not established/);
  assert(!phone.submitted);assert.deepEqual(input,[]);
  await issuerForm(tab,phone,mark); // OTP is never entered before this tab submits its password.
  assert.deepEqual(marks,[]);
  phone.submitted=true;
  await issuerForm(tab,phone,mark);
  await issuerForm(tab,phone,mark); // Stale tree during redirect.
  assert.deepEqual(marks,['tab-otp','tab-redirect']);
  await assert.rejects(issuerForm({...tab,url:()=>'https://other.invalid'},phone,mark));
  assert.notEqual(phone.lastCode,state.lastCode);
  handoff.confirmed('outsider',phone);
  assert.throws(()=>handoff.confirmed('outsider',phone));
  const returning=handoff.browser('outsider',state);
  assert(returning.returning&&returning.lastCode===phone.lastCode);
  assert.throws(()=>handoff.browser('outsider',state));
  assert.deepEqual(fs.readdirSync(site),[]);
  const page=otpPage(input,clicks);
  const next=returningStep(page,returning.user,returning);
  await new Promise(r=>setImmediate(r));
  assert.deepEqual(clicks,['phone']);assert.equal(input.length,1);
  now+=30000;
  await next;
  assert.deepEqual(clicks,['phone','web']);assert.equal(input.length,2);assert.notEqual(input[0],input[1]);
  await assert.rejects(returningStep(page,returning.user,returning),/already submitted/);
  assert.equal(clicks.length,2);
});

test('missing, incomplete, public, linked or mismatched handoffs do not authorize a return',t=>{
  const {site,state}=setup(t);
  assert.throws(()=>handoff.phone('reader'));
  assert.throws(()=>handoff.offer('reader',{...state,secret:null}));
  assert.throws(()=>handoff.offer('../bad',state));
  handoff.offer('reader',state);
  const file=path.join(site,'files-reader-enrolled');
  fs.chmodSync(file,0o644);
  assert.throws(()=>handoff.phone('reader'));
  fs.chmodSync(file,0o600);
  const link=path.join(site,'files-owner-enrolled');fs.symlinkSync(file,link);
  assert.throws(()=>handoff.phone('owner'));fs.unlinkSync(link);
  fs.linkSync(file,link);assert.throws(()=>handoff.phone('reader'));fs.unlinkSync(link);
  const phone=handoff.phone('reader');
  assert.throws(()=>handoff.browser('reader',state));
  handoff.confirmed('reader',phone);
  assert.throws(()=>handoff.browser('reader',{...state,user:'another'}));
});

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
  return {url:()=>issuer+'/realms/p0v3/login-actions/authenticate',locator,getByText:()=>locator('verify')};
}

test('independent browser waits out the phone code, then submits once',async t=>{
  const {site,state}=setup(t),input=[],clicks=[];
  let now=1800000000000;
  t.mock.method(Date,'now',()=>now);
  handoff.offer('outsider',state);
  const phone=handoff.phone('outsider');
  assert.throws(()=>handoff.phone('outsider'));
  await returningStep(otpPage(input,clicks),phone.user,phone,{androidDom:true});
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

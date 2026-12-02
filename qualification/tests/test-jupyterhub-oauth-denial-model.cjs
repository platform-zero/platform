'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {denialModel}=require('./jupyterhub-oauth-denial-model.cjs');
const {origin,paths}=require('../runners/guest_jupyterhub_record.cjs');
const name='p0v3-'+'a'.repeat(24)+'.ipynb';
const state='A'.repeat(22),subject=i=>`00000000-0000-4000-8000-00000000000${i}`;
const options={phase:'install',actor:'bob',actorSubject:subject(1),worker:'alice',workerSubject:subject(2),
  name,context:'original-context',frame:'main'};
function fixture(a=options) {
  const target=a.worker==='alice'?paths(a.name).tree:origin+'/user/bob/lab';
  const auth=origin+'/hub/api/oauth2/authorize';
  const url=auth+'?'+new URLSearchParams({client_id:`jupyterhub-user-${a.worker}`,redirect_uri:`/user/${a.worker}/oauth_callback`,
    response_type:'code',state,code_challenge:'B'.repeat(43),code_challenge_method:'S256'});
  const event={context:a.context,frame:a.frame,mainDocument:true,method:'GET',fromServiceWorker:false};
  const self={...event,url:origin+'/hub/api/user',status:200,redirectedFrom:null,session:'original-session',
    person:{name:a.actor,subject:a.actorSubject,admin:false}};
  const active={running:true,worker:a.worker,subject:a.workerSubject,pending:null,route:`/user/${a.worker}/`,instance:'original-instance'};
  return {before:self,after:structuredClone(self),activeBefore:active,activeAfter:{...active},chain:[
    {...event,url:target,status:302,redirectedFrom:null,requestId:'target',location:url},
    {...event,url,status:403,redirectedFrom:'target',requestId:'authorize',location:null}],
    terminal:{context:a.context,frame:a.frame,url,nativeMessage:`You do not have permission to access Server at /user/${a.worker}/`,
      callbackSeen:false,authorizationCodeSeen:false,loginOrConsentSeen:false,protectedContentSeen:false}};
}
const refused=/Hub OAuth refusal model rejected/;
const rewrite=(e,k,v)=>{
  const u=new URL(e.chain[1].url); if(v===null)u.searchParams.delete(k);else u.searchParams.set(k,v);
  e.chain[0].location=e.chain[1].url=e.terminal.url=u.href;
};

test('one stock refusal binds both assigned roles, or an unallocated outsider, to a running foreign slot',()=>{
  for(const a of [options,{...options,actor:'alice',worker:'bob'},
    {...options,phase:'restore',actor:'outsider'},{...options,phase:'reboot'}]) {
    const review=denialModel(a),e=fixture(a);
    assert.equal(review(e),true);assert.throws(()=>review(e),refused);
  }
  assert.throws(()=>denialModel({...options,phase:'restore',actor:'alice',worker:'bob'}),refused);
  assert.throws(()=>denialModel({...options,actor:'alice'}),refused);
});

test('login redirects, inactive-worker fallback, and unsigned or replaced originals are not a denial',()=>{
  for(const change of [
    e=>{e.chain[0].status=404;},e=>{e.chain[0].location=origin+'/hub/login';},
    e=>{e.chain[1].status=400;},e=>{e.chain[1].status=200;},e=>{e.chain[1].status=502;},
    e=>{e.chain[1].location='/hub/login';},e=>{e.activeBefore.running=false;},e=>{e.activeAfter.instance='replacement';},
    e=>{e.activeBefore.pending='spawn';},e=>{e.activeAfter.route='/user/bob/';},e=>{e.after.person.name='alice';},
    e=>{e.after.person.subject=subject(8);},e=>{e.after.person.admin=true;},e=>{e.after.session='other-session';},
    e=>{e.after.context='parallel';},e=>{e.chain[1].fromServiceWorker=true;},e=>{e.chain[1].frame='child';},
    e=>{e.chain[1].redirectedFrom=null;},e=>{e.chain[1].requestId='target';},
  ]) {
    const review=denialModel(options), e=fixture();change(e);
    assert.throws(()=>review(e),refused);assert.throws(()=>review(fixture()),refused);
  }
});

test('OAuth refusal must be for the pinned worker client, same-host relative callback, and fresh S256 request',()=>{
  for(const [k,v] of [['client_id','jupyterhub-user-bob'],['redirect_uri',origin+'/user/alice/oauth_callback'],
    ['redirect_uri','/user/bob/oauth_callback'],['response_type','token'],['state',null],['state','short'],
    ['code_challenge_method','plain'],['code_challenge','short'],['scope','access:servers'],['code','not-an-authorization-code']]) {
    const e=fixture();rewrite(e,k,v);assert.throws(()=>denialModel(options)(e),refused);
  }
  const duplicate=fixture();duplicate.terminal.url=duplicate.chain[0].location=duplicate.chain[1].url+='&state='+state;
  assert.throws(()=>denialModel(options)(duplicate),refused);
  assert.throws(()=>denialModel({...options,priorStates:[state]})(fixture()),refused);
});

test('generic 403, consent, callback, code or protected content cannot satisfy scope refusal',()=>{
  for(const change of [{nativeMessage:'Forbidden'}, {nativeMessage:'You do not have permission to access Server at /user/bob/'},
    {callbackSeen:true},{authorizationCodeSeen:true},{loginOrConsentSeen:true},{protectedContentSeen:true}]) {
    const e=fixture();Object.assign(e.terminal,change);assert.throws(()=>denialModel(options)(e),refused);
  }
  const e=fixture();e.chain.push({url:origin+'/user/alice/oauth_callback'});
  assert.throws(()=>denialModel(options)(e),refused);
});

'use strict';
const assert=require('node:assert/strict');
const {test}=require('node:test');
const vm=require('node:vm');
const {passwordDenial}=require('./sso.cjs');
const {visitorStatus}=require('./web.cjs');

test('visitor detail and edit require object absence, not generic denial',()=>{
  assert.equal(visitorStatus({status:()=>404}),404);
  for(const code of [200,302,401,403,429,500,'404']){
    assert.throws(()=>visitorStatus({status:()=>code}),assert.AssertionError);
  }
});

const app=require('../../journey_core/browser.cjs').origin('donetick');
const steps=new Map(require('../../full_stack/failure-steps.json').donetick);
const reason='Password authentication is disabled on this instance. Please sign in with SSO.';

function fixture({status=403,error=reason,cookies=['_p0v3_edge'],location=new URL(app+'/login')}={}){
  const requests=[],labels=[];
  const page={
    url:()=>app+'/login',context:()=>({cookies:async target=>{
      assert.equal(target,app);return cookies.map(name=>({name}));
    }}),
    evaluate:(probe,expected)=>vm.runInNewContext(`(${probe})(expected)`,{
      expected,location,AbortSignal,fetch:async(path,options)=>{
        requests.push(path);
        assert.equal(options.method,'POST');assert.equal(options.redirect,'manual');
        assert.equal(options.body,'{}');assert.equal(options.headers['Content-Type'],'application/json');
        assert(options.signal instanceof AbortSignal);
        if(status===null)throw Error('private transport error');
        return {status,json:async()=>({error})};
      }
    })
  };
  return {run:()=>passwordDenial(page,label=>labels.push(steps.get(label))),requests,labels};
}

test('one empty login request requires the pinned native denial, not an edge status',async()=>{
  const ok=fixture();await ok.run();assert.deepEqual(ok.requests,['/api/v1/auth/login']);
  for(const [status,label] of [[403,'foreign'],[0,'redirect'],[429,'throttled'],[502,'bad-gateway'],
                               [500,'server-error'],[200,'response'],[null,'transport']]){
    const check=fixture({status,error:'private response text'});
    await assert.rejects(check.run(),/^Error: native password refusal not (?:verified|observed)$/);
    assert.deepEqual(check.labels,['password-denial-'+label]);
    assert.deepEqual(check.requests,['/api/v1/auth/login']);
  }
});

test('no login probe without the gateway, after native sign-in, or on a replaced document',async()=>{
  for(const options of [{cookies:[]},{cookies:['_p0v3_edge','refresh_token']},
                       {location:new URL(app+'/auth/oauth2')},{location:new URL('https://other.invalid/login')}]){
    const check=fixture(options);await assert.rejects(check.run());assert.deepEqual(check.requests,[]);
  }
});

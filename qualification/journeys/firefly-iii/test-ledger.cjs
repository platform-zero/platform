'use strict';
// Deterministic driver controls only. No browser evidence or finance service.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {origin,enterExpense,login,nextLogin}=require('./web.cjs');
test('a fresh ledger context requires a completed previous login and keeps OTP separation',()=>{
 const state={role:'owner',password:'synthetic',secret:'synthetic',user:'example',lastCode:'used',singleLogin:true};
 for(const submitted of [false,true])assert.throws(()=>nextLogin({...state,submitted}));
 const previous={...state,submitted:true,otpSubmitted:true};assert.deepEqual(nextLogin(previous),state);
 assert(previous.submitted&&previous.otpSubmitted);
});
test('the onboarding inventory binds the seeded asset, savings account and cash wallet',()=>{
 const {starterAccounts}=require('./web.cjs');
 const a={id:'1',attributes:{name:'Cash wallet'}},b={id:'2',attributes:{name:'Separate 123'}};
 const c={id:'3',attributes:{name:'Separate 123 savings account'}};
 for(const records of [[a,b,c],[c,a,b],[b,c,a]])assert.deepEqual(starterAccounts(records,b.attributes.name),['2','1','3']);
 for(const records of [[a,b],[b,c],[a,c],[a,b,b],[a,b,c,c],[a,b,{...c,id:'1'}],[a,b,{...c,attributes:{name:'foreign'}}]])
  assert.throws(()=>starterAccounts(records,b.attributes.name));
});
const {submitOnce}=require('./importer.cjs');
const {EventEmitter}=require('node:events');
const {origin:route}=require('../../journey_core/browser.cjs');

test('an importer success message cannot mask an ambiguous start or failed poll',async()=>{
  for(const fault of [null,'wrong job','wrong receipt','failed start','repeated start','missing poll','HTTP 500',
      'lost','visible','late','unsettled','unfinished','malformed','wrong origin','wrong method','other job','late poll','lost click']){
    const job='34009326-7c26-4c65-a2ae-932089854819';
    const url=route('firefly-importer')+'/submit-data/'+job;
    const page=new EventEmitter();let clicks=0,reads=0;
    const reply=(step,status,target=url)=>{
      const request={url:()=>target+'/'+step,method:()=>step==='start'||fault==='wrong method'?'POST':'GET'};
      page.emit('request',request);
      if(status===undefined)return;
      if(status)page.emit('response',{request:()=>request,status:()=>status,json:async()=>{
        if(fault==='malformed')throw Error('truncated');
        return {status:fault==='unfinished'?'submission_running':'submission_done'};
      }});
      else page.emit('requestfailed',request);
    };
    let waits=0;
    page.waitForTimeout=async ms=>{
      assert(ms>1000);waits++;
      if(waits===1&&fault!=='missing poll')reply('status',fault==='late poll'?500:200);
    };
    page.url=()=>fault==='wrong job'?url+'0':url;
    page.waitForResponse=async match=>{
      const response={url:()=>url+'/start',request:()=>({method:()=>'POST'}),status:()=>fault==='failed start'?500:200,
        json:async()=>({status:'submission_running',identifier:fault==='wrong receipt'?'other':job})};
      assert(match(response));assert(!match({...response,url:()=>url+'/status'}));
      assert(!match({...response,request:()=>({method:()=>'GET'})}));
      return response;
    };
    page.getByRole=()=>({click:async()=>{
      clicks++;if(fault==='lost click')throw Error('uncertain');
      reply('start',fault==='failed start'?500:200);
      if(fault==='repeated start')reply('start',200);
      if(fault==='HTTP 500')reply('status',500);
      if(fault==='lost')reply('status',0);
      if(fault==='unsettled')reply('status');
      if(fault==='other job')reply('status',200,url+'0');
      if(fault==='wrong origin')reply('status',200,'https://other.invalid/submit-data/'+job);
      if(fault!=='missing poll')reply('status',200);
    }});
    page.getByText=()=>({first(){return this;},filter(){return this;},waitFor:async()=>{},isVisible:async()=>true,count:async()=>Number(fault==='visible')});
    const action=submitOnce(page,job,async()=>{reads++;if(fault==='late')reply('status',500);return 'record';});
    if(fault)await assert.rejects(action);else assert.equal(await action,'record');
    assert.equal(clicks,fault==='wrong job'?0:1);
    assert.equal(reads,!fault||fault==='late'?1:0);
    assert.deepEqual(page.eventNames(),[]);
  }
});

function fixture(fault){
  const actions=[],values=new Map();
  let ready=false;
  function locator(selector){
    return {
      filter(){return this;},first(){return this;},
      async waitFor(){if(selector.startsWith('label'))ready=true;},
      async fill(value){assert(ready);values.set(selector,value);},
      async inputValue(){return fault==='changed'&&selector.startsWith('#source')?'other':values.get(selector);},
      async press(key){assert.equal(key,'Tab');},
      async getAttribute(name){assert.equal(name,'aria-controls');return 'sources';},
      getByText(name){assert.equal(selector,'#sources');assert.equal(name,'Test wallet');return locator('choice');},
      async click(){actions.push(selector);}
    };
  }
  const page={locator,url:()=>origin+'/transactions/create/withdrawal',
    goto:async url=>{assert.equal(url,page.url());return {status:()=>200};},
    waitForResponse:async predicate=>{
      const receipt=(host,method)=>({url:()=>host+'/api/v1/transactions?language=en',request:()=>({method:()=>method})});
      assert(!predicate(receipt('https://foreign.invalid','POST')));
      assert(!predicate(receipt(origin,'GET')));assert(predicate(receipt(origin,'POST')));
      if(fault==='lost')throw Error('uncertain');
      return {status:()=>fault==='denied'?403:201};
    },
    waitForURL:async predicate=>{
      assert(!predicate(new URL(page.url())));
      assert(predicate(new URL(origin+'/transactions/show/42')));
      if(fault==='navigation')throw Error('uncertain');
    }};
  return {actions,run:()=>enterExpense(page,'Test wallet','Note','Merchant')};
}

test('one expense submission only with intact fields, including on ambiguous failure',async()=>{
  for(const fault of [null,'changed','lost','denied','navigation']){
    const {actions,run}=fixture(fault);
    if(fault)await assert.rejects(run());else await run();
    assert.deepEqual(actions,fault==='changed'?['choice']:['choice','button.btn-success:visible']);
  }
});

test('an incomplete or mismatched returning enrollment fails before any navigation',async()=>{
  const browser={newContext:async()=>({route:async()=>{},newPage:async()=>({setDefaultTimeout(){},locator(){return {first(){}};},addLocatorHandler(){}})})};
  for(const state of [{user:'test',role:'owner'},{user:'test',role:'outsider',password:'synthetic',secret:'synthetic'}]){
    await assert.rejects(login(browser,'owner',state),{name:'AssertionError'});
  }
});

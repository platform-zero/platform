'use strict';
// No browser, recovery material or account operation. This file runs in its own Node test process.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
Object.assign(process.env,{PW_CASE_ROSTER:'call-web',PW_JOURNEY_SITE:'disposable',PW_LIVEKIT_MODE:'sso'});
const element=require('../element/client.cjs');
const sso=require('../element/sso.cjs');
const keys=require('../element/device-key.cjs');
const {caller,join}=require('./web.cjs');
const {chat,origin}=require('../../journey_core/browser.cjs');

function fixture(t){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'p0-call-'));
  process.env.PW_SITE=dir;
  t.after(()=>fs.rmSync(dir,{recursive:true}));
  const page={};
  const signin=t.mock.method(element,'login',async(_,role)=>{assert.equal(role,'member-a');return page;});
  const who=t.mock.method(sso,'who',async p=>{assert.equal(p,page);return element.mxid('member-a');});
  const create=t.mock.method(keys,'create',async p=>{assert.equal(p,page);return 'never persist';});
  return {dir,page,signin,who,create};
}

test('only the new dedicated call member commissions the first browser device once',async t=>{
  const {dir,page,signin,create}=fixture(t);
  const stages=[];
  assert.equal(await caller({},stage=>stages.push(stage)),page);
  assert.deepEqual(stages,['caller-identity','caller-device']);
  await assert.rejects(caller({}),{code:'EEXIST'});
  assert.equal(signin.mock.callCount(),1);assert.equal(create.mock.callCount(),1);
  assert.deepEqual(fs.readdirSync(dir),['caller-commissioning']);
  assert.equal(fs.statSync(path.join(dir,'caller-commissioning')).size,0);
});

test('an ambiguous sign-in cannot be replayed to create a key',async t=>{
  const {signin,create}=fixture(t);
  signin.mock.mockImplementation(async()=>{throw Error('disconnected');});
  await assert.rejects(caller({}),/disconnected/);
  await assert.rejects(caller({}),{code:'EEXIST'});
  assert.equal(signin.mock.callCount(),1);assert.equal(create.mock.callCount(),0);
});

test('a delayed widget or lost admission never repeats the call controls',async()=>{
  for(const outcome of ['joined','lost-open','lost-admission','denied']){
    let turns=0,requests=0;const clicks=[],stages=[];
    function button(name){return {
      first(){return this;},last(){return this;},
      isVisible:async()=>true,
      async click(){clicks.push(name);if(outcome==='lost-open')throw Error('lost opening receipt');},
    };}
    const frame={url:()=>chat+'/widgets/element-call/index.html',getByRole:(_,o)=>button(o.name)};
    const p={
      on(){},off(){},getByText:button,getByRole:(_,o)=>button(o.name),
      frames:()=>++turns<3?[{url:()=>''}]:[frame],
      async waitForResponse(matches){
        requests++;
        const r={url:()=>origin('matrix-rtc')+'/livekit/jwt/sfu/get',request:()=>({method:()=>'POST'}),status:()=>outcome==='denied'?403:200};
        assert(matches(r));assert(!matches({...r,request:()=>({method:()=>'GET'})}));
        assert(!matches({...r,url:()=>chat+'/livekit/jwt/sfu/get'}));
        if(outcome==='lost-admission')throw Error('lost admission receipt');
        return r;
      },
    };
    const result=join(p,()=>stages.push('admission'),{callee:true});
    if(outcome==='joined')await result;
    else await assert.rejects(result,outcome==='denied'?{name:'AssertionError'}:/lost/);
    const opened=outcome!=='lost-open';
    assert.deepEqual(clicks,opened?['Join video call','Join call']:['Join video call']);
    assert.deepEqual(stages,opened?['admission']:[]);assert.equal(requests,Number(opened));
  }
});

test('opening the video menu and choosing Element Call are distinct, non-repeatable actions',async()=>{
  for(const outcome of ['joined','wrong-menu','lost-menu','lost-choice','lost-admission','already-open']){
    const actions=[],stages=[];let turns=0;
    const click=async name=>{actions.push(name);if(outcome==='lost-'+name)throw Error('lost '+name);};
    const frame={url:()=>chat+'/widgets/element-call/index.html',getByRole:(_,o)=>{
      assert.equal(o.name,'Join call');return {isVisible:async()=>true,click:()=>click('admission')};
    }};
    const choice={and(selector){assert.equal(selector,'.mx_RoomHeader_videoCallOption');return this;},
      waitFor:async()=>assert.deepEqual(actions,['menu']),evaluate:async()=>outcome==='wrong-menu'?'voice':'video',
      click:()=>click('choice')};
    const p={on(){},off(){},frames:()=>outcome==='already-open'||++turns>3?[frame]:[],
      getByRole(role,options){assert.equal(role,'menuitem');assert.deepEqual(options,{name:'Element Call',exact:true});return choice;},
      locator(css){
        if(css.startsWith('.'))return css;
        assert(css.includes('[aria-haspopup="menu"]'));
        if(css.endsWith('[aria-expanded="false"]'))return {isVisible:async()=>true,click:()=>click('menu')};
        assert(css.endsWith('[aria-expanded="true"]'));
        return {getAttribute:async name=>{assert.equal(name,'aria-controls');return 'video';}};
      },
      async waitForResponse(){if(outcome==='lost-admission')throw Error('lost admission');return {status:()=>200};},
    };
    const run=join(p,()=>stages.push('admission'),{mark:s=>stages.push(s)});
    if(['joined','already-open'].includes(outcome))await run;
    else await assert.rejects(run,outcome==='wrong-menu'?/unbound Element Call menu/:/lost/);
    const expected=outcome==='already-open'?['admission']:['menu','choice','admission'].slice(0,
      ['lost-menu','wrong-menu'].includes(outcome)?1:outcome==='lost-choice'?2:3);
    assert.deepEqual(actions,expected);
    assert.deepEqual(stages,outcome==='already-open'?['admission']:
      ['caller-menu','caller-choice','caller-widget','admission'].slice(0,expected.length===3?4:expected.length));
  }
});

test('wrong subject and previous enrollment cannot authorize a new key',async t=>{
  const {signin,who,create}=fixture(t);
  const previous=element.statePath('member-a');
  fs.symlinkSync('missing',previous);
  await assert.rejects(caller({}),/existing caller/);
  fs.unlinkSync(previous);
  assert.equal(signin.mock.callCount(),0);
  who.mock.mockImplementation(async()=>element.mxid('member-b'));
  await assert.rejects(caller({}),{name:'AssertionError'});
  await assert.rejects(caller({}),{code:'EEXIST'});
  assert.equal(signin.mock.callCount(),1);assert.equal(create.mock.callCount(),0);
});

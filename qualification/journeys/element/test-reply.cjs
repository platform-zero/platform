'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {checkReply,boundReply}=require('./paired-web.cjs');

test('Custom Tab credentials require secure TLS on the unchanged issuer target',async()=>{
  const {secureTab}=require('../../journey_core/tab-security.cjs');
  const {EventEmitter}=require('node:events');
  const origin='https://issuer.example',tls={protocol:'TLS 1.3',sanList:['issuer.example']};
  const good={status:404,securityState:'secure',securityDetails:tls};
  let current=origin,state=good,secure=true,detached=0;
  const session=new EventEmitter();
  session.send=async method=>{
    if(method==='Network.enable')return;
    assert.equal(method,'Page.getFrameTree');
    return {frameTree:{frame:{securityOrigin:origin,secureContextType:'Secure'}}};
  };
  session.detach=async()=>{session.removeAllListeners();detached++;};
  const page={url:()=>current,context:()=>({newCDPSession:async p=>{assert.equal(p,page);return session;}}),evaluate:async(_,url)=>{
    assert.equal(new URL(url).pathname,'/favicon.ico');
    session.emit('Network.responseReceived',{response:{url,...state}});return secure?404:0;
  }};
  await secureTab(page,origin);
  for(state of [{...good,securityState:'insecure'},{...good,fromServiceWorker:true},
      {...good,securityDetails:{...tls,protocol:'TLS 1.0'}},
      {...good,securityDetails:{...tls,sanList:['other.example']}}])await assert.rejects(secureTab(page,origin));
  state=good;secure=false;await assert.rejects(secureTab(page,origin));
  const evaluate=page.evaluate;secure=true;
  page.evaluate=async(...args)=>{current='https://other.example';return evaluate(...args);};
  await assert.rejects(secureTab(page,origin));await assert.rejects(secureTab(page,origin));
  assert.equal(detached,7);
});

test('MAS approval needs a main-frame consent POST and never repeats a retiring click',async()=>{
  const {consent}=require('./custom-tab.cjs');
  const {origin}=require('../../journey_core/routes.cjs');
  const {EventEmitter}=require('node:events');
  const mas=origin('matrix-auth');
  for(const mode of ['posted','delayed','ordinary','redirect','foreign','other-route','other-grant','other-query','iframe','fetch','wrong-method','unobserved','wrong-form','unrelated-error','expired']){
    const p=new EventEmitter(),frame={};let clicks=0;
    let url=mas+(mode==='redirect'?'/upstream/callback/example':'/consent/id');
    p.mainFrame=()=>frame;p.url=()=>url;
    const request={method:()=>mode==='wrong-method'?'GET':'POST',frame:()=>mode==='iframe'?{}:frame,
      isNavigationRequest:()=>mode!=='fetch',url:()=>mode==='foreign'?'https://other.invalid/consent/id':
        mode==='other-route'?mas+'/login':mode==='other-grant'?mas+'/consent/other':mode==='other-query'?url+'?wrong':url};
    p.getByRole=(_,options)=>({isVisible:async()=>{
      if(mode==='redirect')url=mas+'/consent/id';
      return options.name==='Allow';
    },isEnabled:async()=>true,
      evaluate:async(fn,expected)=>{
        global.location=new URL(p.url());
        try{
          fn({isConnected:true,getClientRects:()=>[{}],form:{method:mode==='wrong-form'?'get':'post',action:p.url()},
              click(){
                clicks++;
                if(mode==='delayed')setImmediate(()=>p.emit('request',request));
                else if(mode!=='unobserved')p.emit('request',request);
              }},expected);
        }finally{delete global.location;}
        if(mode!=='ordinary')throw Error(mode==='unrelated-error'?'other failure':'Execution context was destroyed');
      }});
    const valid=['posted','delayed','ordinary','redirect'].includes(mode);
    const approval=consent(p,{timeout:valid?3000:10,deadline:mode==='expired'?0:Infinity});
    p.emit('request',request);assert.equal(approval.posted(),false);
    if(mode==='redirect'){
      await approval.advance();assert.equal(clicks,0);assert.equal(approval.posted(),false);
    }
    if(valid)await approval.advance();else await assert.rejects(approval.advance());
    assert.equal(p.listenerCount('request'),0);
    p.emit('request',request);
    await approval.advance();assert.equal(clicks,['wrong-form','expired'].includes(mode)?0:1);assert.equal(approval.posted(),valid);
  }
});

test('Element pending home observation only projects fixed visible controls and session predicates',()=>{
  const {homeFlags}=require('./client.cjs');
  const origin='https://example.invalid';
  const node=(text,visible=true)=>({textContent:text,getAttribute:()=>null,getClientRects:()=>visible?[{}]:[]});
  const globals={location:{origin},window:{mxMatrixClientPeg:{get:()=>({getUserId:()=>'expected',getSyncState:()=>'SYNCING'})}},
    getComputedStyle:()=>({visibility:'visible'}),document:{querySelectorAll:s=>s.startsWith('button')?[node('Done'),node('private'),node('Try again',false)]:[node('')]}};
  const flags=require('node:vm').compileFunction(`return (${homeFlags})`,[],{contextExtensions:[globals]})();
  assert.equal(flags({expected:'expected',origin}),15+(1<<12));
  assert.equal(flags({expected:'different',origin}),13+(1<<12));
  assert.equal(flags({expected:'expected',origin:origin+'x'}),null);
});

test('desktop MAS approval waits for the original navigation without a second action',async t=>{
  const {login,users,chat}=require('./client.cjs');
  const mas=require('../../journey_core/routes.cjs').origin('matrix-auth');
  const {EventEmitter}=require('node:events');
  const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ca-login-')),previous=process.env.PW_SITE;
  t.after(()=>{fs.rmSync(dir,{recursive:true});if(previous===undefined)delete process.env.PW_SITE;else process.env.PW_SITE=previous;});
  process.env.PW_SITE=dir;
  fs.writeFileSync(path.join(dir,'nonmember-issuer'),`login=${users.nonmember}\ninitial-password=${'1'.repeat(64)}\n`);
  const grant=mas+'/consent/original';
  for(const mode of ['delayed','other-grant','get','uncertain']){
    const page=new EventEmitter(),frame={};let clicks=0,here=grant,ticks=0;
    const click=async()=>{
      clicks++;
      if(mode==='uncertain')throw Error('lost click');
      page.emit('request',{frame:()=>frame,isNavigationRequest:()=>true,method:()=>mode==='get'?'GET':'POST',
        url:()=>mode==='other-grant'?mas+'/consent/other':grant});
    };
    const button={first(){return this;},isVisible:async()=>true,isEnabled:async()=>true,click,
      elementHandle:async()=>button,dispose:async()=>{},evaluate:async()=>true};
    const hidden={first(){return this;},isVisible:async()=>false,elementHandles:async()=>[]};
    Object.assign(page,{mainFrame:()=>frame,setDefaultTimeout(){},goto:async()=>{},url:()=>here,
      getByRole:(_,options)=>options.name===(here===grant?'Allow':'New room')?button:hidden,getByText:()=>hidden});
    const original=global.setTimeout;
    const clock=t.mock.method(global,'setTimeout',(fn,ms,...args)=>{
      if(ms===200){if(clicks&&++ticks===2)here=chat;queueMicrotask(fn);return;}
      return original(fn,ms,...args);
    });
    try{
      const pending=login({},'nonmember',{context:{newPage:async()=>page}});
      if(mode==='delayed')assert.equal(await pending,page);else await assert.rejects(pending);
      assert.equal(clicks,1);assert.equal(page.listenerCount('request'),0);
    }finally{clock.mock.restore();}
  }
});

test('only a decrypted reply to this proposal in the same room counts',()=>{
  const expected={room:'!room',phoneEvent:'$reply',webEvent:'$proposal',sender:'@member:example.invalid'};
  const content={'m.relates_to':{'m.in_reply_to':{event_id:expected.webEvent}},msgtype:'m.text'};
  const event={getContent:()=>content,getId:()=>expected.phoneEvent,getSender:()=>expected.sender,
    isEncrypted:()=>true,getType:()=>'m.room.message'};
  let observed=event;
  global.window={mxMatrixClientPeg:{get:()=>({getRoom:id=>id===expected.room?
    {findEventById:key=>key===expected.phoneEvent?observed:null}:null})}};
  try{
    assert.equal(boundReply(expected),true);
    for(const key of Object.keys(expected))assert.equal(boundReply({...expected,[key]:'other'}),false);
    for(const change of [{isEncrypted:()=>false},{getType:()=>'m.room.encrypted'},{getContent:()=>({msgtype:'m.text'})},
      {getContent:()=>({...content,'m.relates_to':{...content['m.relates_to'],rel_type:'m.thread'}})}]){
      observed={...event,...change};assert.equal(boundReply(expected),false);
    }
  }finally{delete global.window;}
});

test('one decrypted phone reply must match the sole observed encrypted event ID',async()=>{
  const msg={count:async()=>1,evaluate:async()=>'$a'};
  await checkReply(msg,new Set(['$a','$a']),'$a');
  for(const ids of [[],['$b'],['$a','$b']])await assert.rejects(checkReply(msg,new Set(ids),'$a'));
  for(const count of [0,2])await assert.rejects(checkReply({...msg,count:async()=>count},new Set(['$a']),'$a'));
  await assert.rejects(checkReply({...msg,evaluate:async()=>'$b'},new Set(['$a']),'$a'));
});

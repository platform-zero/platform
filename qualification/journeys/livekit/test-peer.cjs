'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
Object.assign(process.env,{PW_CASE_ROSTER:'call-phone',PW_JOURNEY_SITE:'disposable',PW_LIVEKIT_MODE:'sso'});
const C=require('../element/client.cjs');
const {silence,departure}=require('./peer.cjs');
const {denyRoom}=require('./phone-web.cjs');

test('mute requires live silent audio and advancing video on consecutive samples',()=>{
  const sample=n=>({ice:true,frames:10+n,video:100+n,audio:100+n,audioClock:n,rms:n?0:.03,
    audioTrack:'mic',audioMuted:false,videoTrack:'camera'});
  for(const bad of [{ice:false},{frames:11},{video:101},{audio:0},{audio:101},{audioTrack:'other'},{videoTrack:'other'},
    {audioClock:1},{audioClock:null},{rms:null},{rms:.01}]){
    const muted=silence(sample(0));
    assert(!muted(sample(1)));assert(!muted({...sample(2),...bad}));assert(!muted(sample(3)));
  }
  const muted=silence(sample(0));
  for(let n=0;n<8;n++)assert(!muted(sample(1)));
  assert(!muted(sample(2)));assert(!muted(sample(3)));assert(muted(sample(4)));
  const mutedTrack=silence(sample(0));
  for(let n=1;n<=3;n++)assert.equal(mutedTrack({...sample(n),audio:100,audioMuted:true}),n===3);
});

test('leave requires the original remote membership to end and inbound media to stop',async()=>{
  for(const role of ['member-a','member-b']){
    const local=[C.mxid(role),'local'],peer=[C.mxid(role==='member-a'?'member-b':'member-a'),'phone'];
    let members=[peer,local],media={},samples=0;
    const page={evaluate:async(_,binding)=>{assert.deepEqual(binding,{room:'!original',local:local[0]});return members;}};
    const left=await departure(page,'!original',role,async p=>{assert.equal(p,page);samples++;return media;});
    for(let i=0;i<5;i++)assert(!await left());
    assert.equal(samples,0);
    members=[local];assert(!await left());members=[local,peer];assert(!await left());
    members=[local];
    for(let n=1;n<=6;n++){media={frames:n,video:100+n,audio:n,rgb:null};assert(!await left());}
    media={rgb:[0,0,255]};assert(!await left());members=null;assert(!await left());
    members=[local];media={};
    for(let i=0;i<6;i++)assert(!await left());
    media=role==='member-a'?{detached:true}:{audio:100,video:200,frames:90};
    assert(!await left());assert(!await left());assert(!await left());assert(await left());
    for(members of [[local,[peer[0],'other']],[local,peer,peer],[['wrong','phone']]])await assert.rejects(left());
  }
});

test('Matrix denial rejects a matching prefix and requires the original join response',async()=>{
  const room='!original:matrix.example';
  const base='https://'+C.hs+'/_matrix/client/v3/';
  let status=403,errcode='M_FORBIDDEN',clicks=0;
  const page={goto:async()=>{},getByRole:()=>({first:()=>({click:async()=>{clicks++;}})}),
    waitForResponse:async match=>{
      const response=(path,method='POST')=>({request:()=>({method:()=>method}),url:()=>base+path,
        status:()=>status,json:async()=>({errcode})});
      for(const path of ['join/'+room+'extra','rooms/'+room+'/joined','rooms/'+room+'/join/other'])
        assert.equal(match(response(path)),false);
      assert.equal(match(response('join/'+room,'GET')),false);
      for(const path of ['join/'+encodeURIComponent(room),'rooms/'+room+'/join'])assert(match(response(path)));
      return response('join/'+room);
    }};
  assert.equal(await C.denied(page,room,[]),403);
  status=404;await assert.rejects(C.denied(page,room,[]));
  status=403;errcode='M_UNKNOWN';await assert.rejects(C.denied(page,room,[]));
  assert.equal(clicks,3);
});

test('phone room denial uses its own authenticated nonmember and exact room',async t=>{
  const browser={},context={close:async()=>{}},caller={context:()=>context};
  const visitor={context:()=>({close:async()=>{}}),evaluate:async()=>C.mxid('nonmember')};
  t.mock.method(C,'login',async(b,role,options)=>{
    assert.equal(b,browser);assert.equal(role,'nonmember');assert.deepEqual(options,{direct:false});return visitor;
  });
  let status=403;
  const denied=t.mock.method(C,'denied',async(p,room)=>{assert.equal(p,visitor);assert.equal(room,'!original');return status;});
  const run=()=>denyRoom(browser,caller,'!original',false);
  assert.equal(await run(),403);
  for(status of [401,404,200,undefined])await assert.rejects(run());
  status=403;visitor.evaluate=async()=>C.mxid('member-b');await assert.rejects(run());
  visitor.context=caller.context;visitor.evaluate=async()=>C.mxid('nonmember');await assert.rejects(run());
  assert.equal(denied.mock.callCount(),5);
});

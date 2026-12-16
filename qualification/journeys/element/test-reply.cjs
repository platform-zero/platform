'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {checkReply,boundReply}=require('./paired-web.cjs');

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

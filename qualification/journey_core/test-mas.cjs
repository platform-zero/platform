'use strict';
// No issuer or browser. Exercise the same request observation used on the two
// independent Element pages; a callback in one context cannot complete another.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {EventEmitter}=require('node:events');
const {issuer,origin}=require('./routes.cjs');
const {witness}=require('../journeys/element/mas-receipt.cjs');
const callback=origin('matrix-auth')+'/upstream/callback/01HFVBY12TMNTYTBV8W921M5FA';
const start=issuer+'/realms/p0v3/protocol/openid-connect/auth?'+new URLSearchParams({
  client_id:'matrix-mas',redirect_uri:callback,response_type:'code',code_challenge_method:'S256',
  code_challenge:'z'.repeat(43),state:'nonce-one'});
const end=callback+'?code=opaque&state=nonce-one';
function page(){
  const p=new EventEmitter(),w=witness();p.mainFrame=()=>p;w.observe(p);
  return {send(url,override={}){p.emit('request',{url:()=>url,frame:()=>p,isNavigationRequest:()=>true,method:()=>'GET',...override});},
    check:w.check,count:()=>p.listenerCount('request')};
}
test('a unique S256 navigation and matching state are mandatory on each MAS return',()=>{
  const a=page(),b=page();a.send(start);b.send(end);
  assert.throws(a.check);assert.throws(b.check);
  const p=page();p.send(start);p.send(end);p.check();assert.equal(p.count(),0);assert.throws(p.check);
  for(const urls of [[end,start],[start,end,end],[start,start,end],[start,end+'&error=denied'],
    [start.replace('matrix-mas','other'),end],[start.replace('S256','plain'),end],
    [start.replace('zzz',''),end],[start.replace('matrix-auth','auth'),end],[start.replace('code&','token&'),end],
    [start+'&state=nonce-one',end],[start,end+'&code=other'],[start,end.replace('opaque','')],
    [start,end.replace('nonce-one','nonce-two')],[start,end.replace('matrix-auth','other')]]){
    const v=page();for(const url of urls)v.send(url);assert.throws(v.check);assert.equal(v.count(),0);
  }
  for(const override of [{method:()=>'POST'},{isNavigationRequest:()=>false},{frame:()=>({})}]){
    const v=page();v.send(start);v.send(end,override);assert.throws(v.check);
  }
});

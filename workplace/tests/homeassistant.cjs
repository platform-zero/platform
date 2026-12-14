'use strict';
// Disposable virtual helpers only. Issue and remove only this run's personal credentials.
const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const {launch,home}=require('../../qualification/journey_core/browser.cjs');
const {context,enter,provision,lamp,evidence,record,hall,porch,cast}=require('../../qualification/journeys/homeassistant/sso.cjs');
const native=require('./native.cjs')('homeassistant');
let stage='admission';
function mark(s){stage=s;console.log('HA native:',s);}
async function issue(page){
  const label='Workplace test '+randomUUID();
  return page.evaluate(async name=>{
    const h=document.querySelector('home-assistant').hass;
    if(h.user.is_admin||h.user.is_owner)throw Error('expected non-admin');
    const token=await h.callWS({type:'auth/long_lived_access_token',client_name:name,lifespan:1});
    const found=(await h.callWS({type:'auth/refresh_tokens'})).filter(x=>x.client_name===name&&!x.is_current);
    if(!token||found.length!==1)throw Error('no unique token');
    return {name,token,id:found[0].id};
  },label);
}
async function revoke(page,{name,id,token}){
  await page.evaluate(async ({name,id})=>{
    const h=document.querySelector('home-assistant').hass;
    const rows=await h.callWS({type:'auth/refresh_tokens'});
    if(rows.filter(x=>x.id===id&&!x.is_current&&x.client_name===name).length!==1)throw Error('wrong credential');
    await h.callWS({type:'auth/delete_refresh_token',refresh_token_id:id});
    if((await h.callWS({type:'auth/refresh_tokens'})).some(x=>x.id===id))throw Error('token retained');
  },{name,id});
  assert.equal((await native(token,'state',hall)).status,401);
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(home,'https://home.p0.home.arpa');
  assert(!cast);assert.equal(hall,'input_boolean.hall_switch');assert.equal(porch,'input_boolean.porch_lamp');
  const b=await launch(home);
  try{
    mark('disposable owner setup');await provision(b);
    mark('resident SSO');const resident=await enter(await context(b),'reader');
    await resident.getByText('Hall switch',{exact:true}).first().waitFor();
    const before=await lamp(resident);assert.equal(before.hall,'off');assert.equal(before.lamp,'off');
    mark('resident grant');const first=await issue(resident);
    assert.equal((await native(first.token,'state',hall)).result.state,'off');
    mark('one virtual switch action');const changed=await native(first.token,'virtual',hall,'on');
    const hits=changed.result.filter(s=>s.entity_id===hall&&s.state==='on');
    assert.equal(hits.length,1);assert.equal(hits[0].context.user_id,record.reader.id);
    const witness=await evidence(resident,before,mark);
    mark('independent observer');const observer=await enter(await context(b),'owner');
    const state=await lamp(observer);assert.equal(state.hall,'on');assert.equal(state.lamp,'on');assert.equal(state.at,witness.at);
    const actor=await observer.evaluate(id=>document.querySelector('home-assistant').hass.states[id].context.user_id,hall);
    assert.equal(actor,record.reader.id);assert.notEqual(actor,record.owner.id);
    await require('../../qualification/journey_core/review.cjs')(resident,home);
    mark('replacement');const second=await issue(resident);assert(second.id!==first.id&&second.token!==first.token);
    await revoke(resident,first);assert.equal((await native(second.token,'state',porch)).result.state,'on');
    mark('revocation');await revoke(resident,second);
    mark('excluded account');const outsider=await enter(await context(b),'outsider');
    assert.equal(await outsider.evaluate(async()=>(await fetch('/api/')).status),401);
    console.log(JSON.stringify({journey:'homeassistant.native-virtual',attributed:true,recorder:true,adminDenied:witness.userList,excluded:403,revoked:401}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('HA native failed:',stage,e.name,String(e.stack).match(/(?:homeassistant|sso|history)\.cjs:\d+/g));process.exitCode=1;});

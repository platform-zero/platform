'use strict';
// Operator setup, not journey evidence. One fresh site's original onboarding, two
// helpers and a rule through HA's configuration interfaces. Never retry a write.
const {randomBytes} = require('node:crypto');
const native = require('../../journey_core/routes.cjs').origin('home-native');
async function provision(page) {
  await page.goto(native+'/manifest.json');
  const member = {username:'resident', password:randomBytes(24).toString('hex')};
  await page.evaluate(async ({ownerPassword,member,verifyList})=>{
    const base=location.origin+'/';
    let access;
    async function request(path, body) {
      const res=await fetch(path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json',...(access?{Authorization:'Bearer '+access}:{})},body:JSON.stringify(body)});
      if(!res.ok) throw Error(`${path} status ${res.status}`);
      return res.json();
    }
    const steps=await request('/api/onboarding');
    if(steps.find(s=>s.step==='user')?.done!==false) throw Error('not a fresh site');
    const user=await request('/api/onboarding/users',{name:'House owner',username:'houseowner',password:ownerPassword,client_id:base,language:'en'});
    const token=await fetch('/auth/token',{method:'POST',body:new URLSearchParams({grant_type:'authorization_code',client_id:base,code:user.auth_code})});
    if(!token.ok) throw Error('owner authorization failed');
    access=(await token.json()).access_token;
    await request('/api/onboarding/core_config',{});
    await request('/api/onboarding/integration',{client_id:base,redirect_uri:base});
    await request('/api/onboarding/analytics',{});
    const socket=new WebSocket('wss://'+location.host+'/api/websocket');
    const pending=new Map(); let id=0;
    try {
      await new Promise((ok,no)=>{
        socket.onerror=()=>no(Error('owner ws unavailable'));
        socket.onmessage=e=>{const m=JSON.parse(e.data);
          if(m.type==='auth_required') socket.send(JSON.stringify({type:'auth',access_token:access}));
          else if(m.type==='auth_ok') ok(); else no(Error('owner ws refused'));
        };
      });
      socket.onmessage=e=>{const m=JSON.parse(e.data); const p=pending.get(m.id); if(!p)return;pending.delete(m.id);m.success?p.ok(m.result):p.no(Error(`${p.type}: ${m.error?.code}`));};
      const cmd=(type,data={})=>new Promise((ok,no)=>{pending.set(++id,{ok,no,type});socket.send(JSON.stringify({id,type,...data}));});
      const {user:actor}=await cmd('config/auth/create',{name:'House resident',group_ids:['system-users']});
      if(actor.is_owner || actor.group_ids.includes('system-admin')) throw Error('not an ordinary account');
      if(verifyList){const users=await cmd('config/auth/list');if(!users.some(u=>u.id===actor.id))throw Error('owner user list missing resident');}
      await cmd('config/auth_provider/homeassistant/create',{user_id:actor.id,...member});
      await cmd('input_boolean/create',{name:'Hall switch'});
      await cmd('input_boolean/create',{name:'Porch lamp'});
      await request('/api/config/automation/config/porch_rule',{alias:'Turn on the porch lamp',triggers:[{trigger:'state',entity_id:'input_boolean.hall_switch',from:'off',to:'on'}],actions:[{action:'input_boolean.turn_on',target:{entity_id:'input_boolean.porch_lamp'}}],mode:'single'});
      await cmd('lovelace/dashboards/create',{url_path:'house-controls',title:'House controls',show_in_sidebar:true,require_admin:false});
      await cmd('lovelace/config/save',{url_path:'house-controls',config:{views:[{title:'Hall',path:'hall',cards:[{type:'entities',title:'House controls',show_header_toggle:false,entities:['input_boolean.hall_switch','input_boolean.porch_lamp']}]}]}});
    } finally {socket.close();}
  },{ownerPassword:randomBytes(32).toString('hex'),member,verifyList:process.env.PW_HA_MODE==='direct'});
  return member;
}
module.exports={provision,native};

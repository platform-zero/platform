'use strict';
// Filters the *stock frontend's* frames. No socket client, token supplier, native host or HTTP bearer exception.
const {need} = require('./guest_multi_origin.cjs');
const {roles,trigger,result,period} = require('./guest_homeassistant_contract.cjs');
const socketURL='wss://home.p0.home.arpa/api/websocket';
const reads = new Set(['get_config','get_services','get_states','get_panels','subscribe_entities','subscribe_config','subscribe_services','auth/current_user',
  'frontend/subscribe_panels','persistent_notification/subscribe',
  'lovelace/config','lovelace/dashboards/list','lovelace/resources','frontend/get_themes','frontend/get_translations',
  'frontend/get_user_data','config/auth/list','config/entity_registry/list_for_display','config/entity_registry/list',
  'config/area_registry/list','config/floor_registry/list','config/device_registry/list','config/label_registry/list',
  'config/category_registry/list','config/entity_registry/get','system_health/info','subscribe_events','ping','unsubscribe_events']);
const only=(x,fields)=>x && Object.keys(x).every(k=>fields.includes(k));
function triggerFrame(f) {
  if (!only(f,['id','type','domain','service','service_data','target','return_response']) ||
      f.domain!=='input_boolean' || !['turn_on','toggle'].includes(f.service) || ![undefined,false].includes(f.return_response)) return false;
  const data=f.service_data??{},target=f.target??{};
  if (![data,target].every(x=>x && typeof x==='object' && !Array.isArray(x) && only(x,['entity_id']))) return false;
  const ids=[data.entity_id,target.entity_id].filter(x=>x!==undefined);
  return ids.length===1 && (ids[0]===trigger || Array.isArray(ids[0]) && ids[0].length===1 && ids[0][0]===trigger);
}
function socketGate(phase,role) {
  need(['install','reboot','restore'].includes(phase) && roles.includes(role));
  let edge=false,armed=false,spent=false,bad=false,ack=null,confirmed=false,accepted=false;
  let historical=null;
  function chart(f) {
    if (!only(f,['id','type','entity_ids','start_time','end_time','minimal_response','no_attributes','significant_changes_only','include_start_time_state']) ||
        !Array.isArray(f.entity_ids) || f.entity_ids.length!==1 || ![trigger,result].includes(f.entity_ids[0]))return false;
    for(const k of ['minimal_response','no_attributes','significant_changes_only','include_start_time_state'])if(k in f && typeof f[k]!=='boolean')return false;
    const now=Date.now(),start=Date.parse(f.start_time),end=f.end_time===undefined?now:Date.parse(f.end_time);
    return start<=end && start>=now-2*86400000 && end<=now+60000;
  }
  function connect(ws) {
    if (!edge || bad || ws.url()!==socketURL) {bad=true; ws.close(); return;}
    // No logging, storing or emitting frame contents; auth is produced by HA itself.
    const server=ws.connectToServer(); let handshake='opening', pending=null;
    server.onMessage(raw=>{
      try {
        if(handshake!=='open') {
          need(typeof raw==='string' && raw.length<=8192);const f=JSON.parse(raw);
          need(f.ha_version==='2026.10.4');
          if(handshake==='opening' && f.type==='auth_required')handshake='challenge';
          else {need(handshake==='sent' && f.type==='auth_ok');handshake='open';accepted=true;}
        } else if(pending!==null) {
          need(typeof raw==='string' && raw.length<=1048576);
          for(const f of [].concat(JSON.parse(raw))) if(f.type==='result' && f.id===pending){
            need(f.success===true && f.result?.context && !ack);
            ack={id:f.result.context.id,user:f.result.context.user_id};pending=null;
          }
        }
        ws.send(raw);
      }catch(_){bad=true;ws.close();server.close();}
    });
    ws.onMessage(raw=>{
      try {
        need(!bad && typeof raw==='string' && raw.length<=65536);
        const f=JSON.parse(raw); need(f && !Array.isArray(f));
        if (handshake!=='open') {need(handshake==='challenge' && f.type==='auth' && only(f,['type','access_token']) && typeof f.access_token==='string' && f.access_token.length>0); handshake='sent';}
        else {
          need(Number.isSafeInteger(f.id) && f.id>0);
          if (f.type==='call_service') {need(armed && !spent && triggerFrame(f)); armed=false; spent=true;pending=f.id;}
          else if (f.type==='history/history_during_period' || f.type==='history/stream') {
            const {id,...payload}=f;
            if (historical && Object.keys(payload).length===Object.keys(historical).length && Object.entries(historical).every(([k,v])=>JSON.stringify(payload[k])===JSON.stringify(v)))historical=null;
            else need(chart(f));
          } else if (f.type==='supported_features') need(only(f,['id','type','features']) && only(f.features,['coalesce_messages']));
          else need(reads.has(f.type));
        }
        server.send(raw);
      } catch (_) {bad=true; ws.close(); server.close();}
    });
  }
  return {connect,historyRead(e){need(edge && accepted && !bad && !historical);historical=period(e);return structuredClone(historical);}, afterGateway(){need(!edge);edge=true;}, arm(){need(edge && accepted && phase==='install' && role==='regular' && !armed && !spent && !bad);armed=true;},
    async confirm(id,user){
      need(spent && !confirmed);
      for(let i=0;i<40 && !ack && !bad;i++)await new Promise(resolve=>setTimeout(resolve,100));
      if(!ack || ack.id!==id || ack.user!==user)bad=true;
      need(!bad);confirmed=true;
    },
    done(){need(edge && accepted && !bad && !historical && !armed && confirmed===spent && spent===(phase==='install' && role==='regular'));}};
}
module.exports={socketURL,socketGate,triggerFrame,readType:t=>reads.has(t)};

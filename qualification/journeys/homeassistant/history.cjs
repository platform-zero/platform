'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
// Observe the History panel's own recorder subscription. Ignore all other
// frames (including authentication), and retain only this helper's state/time.
function historyReadback(page,result='input_boolean.porch_lamp'){
  assert(/^input_boolean\.(?:(?:web|phone)_)?porch_lamp$/.test(result));
  const rows=[]; let requests=0;
  const frames=(payload,visit)=>{let m;try{m=JSON.parse(payload);}catch{return;}for(const v of Array.isArray(m)?m:[m]) if(v)visit(v);};
  page.on('websocket',ws=>{
    const ids=new Set();
    ws.on('framesent',({payload})=>frames(payload,m=>{
      if(m.type==='history/stream'&&m.entity_ids?.includes(result)){ids.add(m.id);requests++;}
    }));
    ws.on('framereceived',({payload})=>frames(payload,m=>{
      // An event without start/end is live state, not a database history chunk.
      if(!ids.has(m.id)||m.type!=='event'||!Number.isFinite(m.event?.start_time)||!Number.isFinite(m.event.end_time))return;
      for(const s of m.event.states?.[result]||[]) if(['off','on'].includes(s.s)&&Number.isFinite(s.lu)) rows.push({state:s.s,time:s.lc??s.lu});
    }));
  });
  return async function verify(origin,at){
    await page.goto(origin+'/history?entity_id='+result,{waitUntil:'domcontentloaded'});
    await page.locator('ha-panel-history').waitFor({timeout:supervision.limit(25000)});
    const end=supervision.until(Date.now(),20000);
    while(Date.now()<end){
      if(rows.some((v,i)=>v.state==='off'&&rows.slice(i+1).some(n=>n.state==='on'&&n.time>v.time&&Math.abs(n.time*1000-Date.parse(at))<2)))return;
      await new Promise(r=>setTimeout(r,150));
    }
    assert.fail(`history readback: ${requests} requests, ${rows.length} recorded states`);
  };
}
module.exports={historyReadback};

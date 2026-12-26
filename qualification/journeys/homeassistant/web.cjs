'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {launch,home,issuerStep,credential,issuer}=require('../../journey_core/browser.cjs');
const {native,provision}=require('./setup.cjs');
const {historyReadback}=require('./history.cjs');
const mode=process.env.PW_HA_MODE || 'historical';
assert(['historical','direct'].includes(mode));
const origin=mode==='direct'?native:home;
const base=origin+'/house-controls/hall';
const trigger='input_boolean.hall_switch',result='input_boolean.porch_lamp';
const pause=ms=>new Promise(r=>setTimeout(r,ms));
async function resident(page,account){
  const id=mode==='historical'?credential('owner','issuer'):null, enrolled={};
  await page.goto(base);
  let entered=false;
  for(let i=0;i<supervision.polls(160);i++){
    const current=new URL(page.url()).origin;
    if(id && current===issuer) await issuerStep(page,'owner',id,enrolled,home);
    else if(current===origin){
      if(await page.getByText('Hall switch',{exact:true}).first().isVisible()) return;
      const user=page.locator('input[name=username],input[autocomplete=username]').first();
      if(!entered&&await user.isVisible()){
        entered=true;
        await user.fill(account.username); await page.locator('input[type=password]').fill(account.password);
        await page.locator('input[type=password]').press('Enter');
      }
    } else throw Error('unexpected login origin');
    await pause(250);
  }
  throw Error('resident dashboard not reached');
}
// Exercise the same read-only admin command which the setup owner used successfully.
async function denyUserList(page){
  const denial=await page.evaluate(async()=>{
    const h=document.querySelector('home-assistant').hass;
    if(h.user.is_admin || h.user.is_owner)throw Error('expected resident');
    try{await h.callWS({type:'config/auth/list'});return 'permitted';}catch(e){return e.code;}
  });assert.equal(denial,'unauthorized');return denial;
}
async function state(page){
  return page.evaluate(([a,b])=>{
    const hass=document.querySelector('home-assistant')?.hass;
    return {name:hass?.user?.name,admin:hass?.user?.is_admin,owner:hass?.user?.is_owner,
      states:[a,b].map(id=>({state:hass?.states[id]?.state,at:hass?.states[id]?.last_changed}))};
  },[trigger,result]);
}
async function run(){
  let admin,browser,stage='provision';
  try{
    admin=await launch(native); const operator=await admin.newPage(); operator.setDefaultTimeout(supervision.limit(18000));
    const member=await provision(operator); await admin.close(); admin=null;
    stage='resident login'; browser=await launch(origin); const context=await browser.newContext(); const page=await context.newPage(); page.setDefaultTimeout(supervision.limit(18000)); await resident(page,member);
    stage='initial dashboard'; const initial=await state(page);
    assert.equal(initial.name,'House resident'); assert.equal(initial.admin,false); assert.equal(initial.owner,false);
    assert.deepEqual(initial.states.map(v=>v.state),['off','off']);
    stage='trigger tap'; const row=page.locator('hui-toggle-entity-row').filter({hasText:'Hall switch'});
    await row.locator('ha-switch').click();
    stage='independent result'; await page.waitForFunction(([a,b])=>{const s=document.querySelector('home-assistant')?.hass?.states;return s?.[a]?.state==='on'&&s?.[b]?.state==='on';},[trigger,result]);
    const after=await state(page); assert(Date.parse(after.states[1].at)>Date.parse(initial.states[1].at));
    stage='recorder history';
    const historyPage=await page.context().newPage();
    await historyReadback(historyPage)(origin,after.states[1].at);
    const controls=mode==='direct'?{userList:await denyUserList(page)}:{};
    console.log(JSON.stringify({journey:'homeassistant-web',mode,...controls,role:'resident',trigger,result,transition:'off→on',recorded:after.states[1].at}));
  }catch(e){const detail=String(e.message).match(/(?:\/api\/[a-z_/]+ status \d{3}|(?:config\/[a-z_/]+|input_boolean\/create|lovelace\/[a-z_/]+): [a-z_]+|history readback: \d+ requests, \d+ recorded states|net::ERR_[A-Z_]+|not a fresh site|not an ordinary account|resident dashboard not reached)/)?.[0];console.error('Home Assistant failed:',stage, detail||e.name);process.exitCode=1;}
  finally{if(admin)await admin.close();if(browser)await browser.close();}
}
if(require.main===module) run();
module.exports={resident,state,origin,mode,denyUserList};

'use strict';
// A separate browser resident watches for the phone's physical UI action. The
// only handoff to the device is the original username/password, never OAuth state.
const {createInterface}=require('node:readline');
const fs=require('node:fs');
const assert=require('node:assert/strict');
const {launch}=require('../../journey_core/browser.cjs');
const {native,provision}=require('./setup.cjs');
const {resident,state,origin,mode,denyUserList}=require('./web.cjs');
const {historyReadback}=require('./history.cjs');
async function main(){
  let admin,browser,input,stage='provision';
  try{
    admin=await launch(native);const member=await provision(await admin.newPage());await admin.close();admin=null;
    stage='resident dashboard';browser=await launch(origin);const ctx=await browser.newContext();const page=await ctx.newPage();await resident(page,member);
    const before=await state(page);assert.equal(before.admin,false);assert.equal(before.name,'House resident');assert.deepEqual(before.states.map(s=>s.state),['off','off']);
    fs.writeFileSync(process.env.PW_SITE+'/resident-login.json',JSON.stringify(member),{flag:'wx',mode:0o600});
    input=createInterface({input:process.stdin});const lines=input[Symbol.asyncIterator]();console.log('READY resident');
    if((await lines.next()).value!=='phone-toggled')throw Error('no phone acknowledgement');
    stage='phone transition';await page.waitForFunction(()=>['input_boolean.hall_switch','input_boolean.porch_lamp'].every(id=>document.querySelector('home-assistant')?.hass?.states[id]?.state==='on'));
    const after=await state(page);assert(Date.parse(after.states[1].at)>Date.parse(before.states[1].at));
    stage='recorder';await historyReadback(await ctx.newPage())(origin,after.states[1].at);
    const controls=mode==='direct'?{webUserList:await denyUserList(page)}:{};
    console.log(JSON.stringify({journey:'homeassistant-companion-to-web-history',mode,...controls,recorded:after.states[1].at,trigger:'input_boolean.hall_switch',result:'input_boolean.porch_lamp',transition:'off→on'}));
  }catch(e){console.error('Paired browser failed:',stage,e.name);process.exitCode=1;}
  finally{if(input){input.close();process.stdin.destroy();}if(admin)await admin.close();if(browser)await browser.close();}
}
main();

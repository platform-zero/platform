'use strict';
// Internal v2 phase body; never a standalone launcher. The caller owns TLS,
// original custody/phase/source lease and real issuer first use. Human native
// onboarding, including analytics and account creation, is NOT this workflow.
const {need}=require('./guest_multi_origin.cjs');
const C=require('./guest_homeassistant_contract.cjs');
const {appGate,login,actor}=require('./guest_homeassistant_login.cjs');
const exact={exact:true}, users=C.HOME+'/config/users';
const {setTimeout:sleep}=require('node:timers/promises');
// Only used for the two read-only commands below. One timeout is terminal.
function readWS(page,query,projection=null) {
  return page.evaluate(async ({query,projection})=>{
    let timer;
    try {
      const rows=await Promise.race([document.querySelector('home-assistant').hass.callWS(query),
        new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('read-timeout')),6000);})]);
      if(!projection) {
        const entries=Object.entries(rows);
        if(entries.length>2 || entries.some(([id,list])=>!query.entity_ids.includes(id) || !Array.isArray(list) || list.length>16))
          throw Error('unexpected-recorder-range');
        return Object.fromEntries(entries.map(([id,list])=>[id,list.map(({s,lu,lc})=>({s,lu,lc}))]));
      }
      return projection.every((a,i)=>{const m=rows.filter(u=>u.id===a.haId && u.username===a.haLogin);
        return m.length===1 && m[0].is_active===true && m[0].system_generated===false && m[0].is_owner===(i===0) && (i===0 ||
          JSON.stringify(m[0].group_ids)==='["system-users"]');});
    }finally{clearTimeout(timer);}
  },{query,projection});
}
async function state(page,id) {
  return page.evaluate(id=>{const s=document.querySelector('home-assistant').hass.states[id];
    if(!s)return null;const {entity_id,state,last_changed,context,attributes}=s;
    return {entity_id,state,last_changed,context,name:attributes.friendly_name,ruleId:attributes.id,lastTriggered:attributes.last_triggered};},id);
}
async function expectState(page,id,want) {
  const s=await state(page,id);need(s?.entity_id===id && s.state===want && s.name===C.names[id]);return s;
}
async function detail(page,id) {
  // Use the stock entity quick bar: no custom card, dashboard, injected DOM
  // event or dependence on the overview displaying every unassigned helper.
  await page.keyboard.press('e');const bar=page.locator('ha-quick-bar');await bar.waitFor();
  await bar.getByRole('textbox').fill(id);await bar.getByText(C.names[id],exact).click();
  const dialog=page.locator('ha-more-info-dialog');await dialog.getByText(C.names[id],exact).waitFor();return dialog;
}
async function history(page,e,g) {
  need(C.ruleState(await state(page,C.automation))===e.ruleTime); // original, still enabled, not triggered again on boot
  await expectState(page,C.result,'on');const dialog=await detail(page,C.result);
  need(await dialog.getByRole('switch').getAttribute('aria-checked')==='true');
  await dialog.getByText(/^(History|Activity)$/i).waitFor();await dialog.locator('state-history-charts').waitFor();
  // The visible result/chart is separate from this exact historical read. Do
  // not claim the chart label alone displays a microsecond-precise event time.
  for(let i=0;i<6;i++) {
    const rows=await readWS(page,g.historyRead(e));
    if(rows?.[C.result]?.some(v=>v.s==='on')) {C.recorded(rows,e);return;}
    if(i<5) await sleep(1000);
  }
  throw Error('original-recorder-event-absent');
}
async function roster(page,actors) {
  await page.goto(users,{waitUntil:'domcontentloaded'});await actor(page,'owner',actors.owner.haId);
  await page.locator('ha-config-users').getByText(actors.regular.haLogin,exact).waitFor();
  // Limit private data leaving the page to the two matching rows' flags. This
  // is an authenticated frontend read, never a runner-supplied access token.
  need(await readWS(page,{type:'config/auth/list'},[actors.owner,actors.regular]));
}
async function denied(page,regular) {
  await page.goto(users,{waitUntil:'domcontentloaded'});
  const fallback=await Promise.race([
    page.locator('home-assistant-main').getByText(/^(Unauthorized|Access denied|Permission denied|You don't have permission[^.]*)[.!]?$/i).waitFor().then(()=>false),
    page.waitForURL(C.HOME+'/lovelace/0',{timeout:15000}).then(()=>true)]);
  await actor(page,'regular',regular.haId);need(!await page.locator('ha-config-users').isVisible());
  // A signed-in fallback to the stock dashboard is not by itself an ACL denial.
  if(fallback){await expectState(page,C.result,'on');await detail(page,C.result);}
  const code=await page.evaluate(async()=>{
    let timer;
    try {await Promise.race([document.querySelector('home-assistant').hass.callWS({type:'config/auth/list'}),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('read-timeout')),6000);})]);}
    catch(e){return e.code;}finally{clearTimeout(timer);}return 'allowed';});
  need(code==='unauthorized');
}
async function installTransition(page,regular,journal,gate) {
  await expectState(page,C.trigger,'off');await expectState(page,C.result,'off');
  need(C.ruleState(await state(page,C.automation))===null);
  const dialog=await detail(page,C.trigger);const control=dialog.getByRole('switch');
  need(await control.count()===1 && await control.getAttribute('aria-checked')==='false');
  await journal('reading-check');gate.arm();await control.click(); // no retry on loss
  await page.waitForFunction(([a,b])=>[a,b].every(id=>document.querySelector('home-assistant').hass.states[id]?.state==='on'),
    [C.trigger,C.result],{timeout:15000});
  const event=C.transition(await expectState(page,C.trigger,'on'),await expectState(page,C.result,'on'),regular.haId,await state(page,C.automation));
  await gate.confirm(event.triggerContext,regular.haId);
  await page.keyboard.press('Escape');await dialog.waitFor({state:'hidden'});return event;
}
async function homePhase({phase,site,actors,original,journal,withEdgePage,password}) {
  const binding=C.phaseInput({phase,site,actors,original,journal});let event=original?.event;
  const contexts=new Set();
  // withEdgePage starts each actor without cookies/storage, performs original
  // issuer login in that context, and installs the exact per-hop/socket guards.
  // It must NOT create a native user or hand this module a pre-signed-in HA page.
  const visit=async(role,work)=>{
    const g=appGate(phase,role,actors[role]);await withEdgePage(role,g,async page=>{
      const ctx=page.context();need(!contexts.has(ctx) && ctx.pages().length===1);contexts.add(ctx);
      await login(page,role,actors[role],g,password);await work(page,g);g.done();
    });
  };
  await visit('owner',async (owner,og)=>{
    await roster(owner,actors);
    await visit('regular',async (regular,g)=>{
      if(phase==='install')event=await installTransition(regular,actors.regular,journal,g);
      else {await expectState(regular,C.trigger,'on');await expectState(regular,C.result,'on');}
      await history(regular,event,g);await denied(regular,actors.regular);
    });
    await owner.goto(C.HOME+'/',{waitUntil:'domcontentloaded'});await actor(owner,'owner',actors.owner.haId);
    await history(owner,event,og);
  });
  need(contexts.size===2);return {binding,event}; // private INSTALL source; not evidence of a phase pass by itself
}
module.exports={homePhase};

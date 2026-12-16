'use strict';
// Isolated DOM control; not a notebook execution or a VM checkpoint.
const assert=require('node:assert/strict');
const {declineKernel}=require('./readback.cjs');
const {start,origin}=require('../jupyterhub/web.cjs');
const {chromium}=require('../seafile/node_modules/playwright-core');
const name='notes.ipynb';
const ui=`<div class="jp-Dialog"><div class="jp-Dialog-header">Select Kernel</div>
 <div class="jp-Dialog-body"><label>Select kernel for: "${name}"</label></div>
 <div class="jp-Dialog-footer"><label><input type="checkbox">Always start the preferred kernel</label>
 <button class="jp-mod-reject">No Kernel</button><button class="jp-mod-accept">Select</button></div></div>`;
async function check(){
  let grants=0,submitted=false,ticks=0;
  const p={on(){},locator:()=>({first(){return this;},click:async()=>{submitted=true;},waitFor:async()=>{}}),
    getByText:()=>({waitFor:async()=>{}}),getByRole:()=>({isVisible:async()=>true,click:async()=>{if(submitted)grants++;}}),
    waitForTimeout:async()=>{ticks++;},url:()=>origin+(ticks<3?'/hub/api/oauth2/authorize':'/user/alice/lab')};
  await start(p,'alice');assert.equal(grants,1);
  const browser=await chromium.launch({executablePath:'/usr/bin/chromium',headless:true});
  try{
    const page=await browser.newPage();page.setDefaultTimeout(800);
    for(const [html,metadata] of [[ui,{}],[ui+ui,{}],[ui.replace(name,'other.ipynb'),{}],
      [ui.replace('Select Kernel','Shutdown'),{}],[ui.replace('<input','<input checked'),{}],
      [ui.replace('jp-mod-reject','jp-mod-accept'),{}],[ui,{kernelspec:null}]]){
      await page.setContent(html);
      await page.evaluate(()=>{
        window.actions=[];document.querySelectorAll('.jp-Dialog').forEach(d=>d.onclick=e=>{
          window.actions.push(e.target.className);d.hidden=true;
        });
      });
      const action=declineKernel(page,name,{metadata});
      if(html===ui&&!Object.hasOwn(metadata,'kernelspec')){
        await action;assert.deepEqual(await page.evaluate(()=>window.actions),['jp-mod-reject']);
      }else{
        await assert.rejects(action);assert.deepEqual(await page.evaluate(()=>window.actions),[]);
      }
    }
  }finally{await browser.close();}
}
if(require.main===module)check().then(()=>console.log('PASS: one consent, native dialog and six refusals')).catch(e=>{console.error(e.name,e.stack.split('\n').find(s=>s.includes('test-dialog.cjs')));process.exitCode=1;});

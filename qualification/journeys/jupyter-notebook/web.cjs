'use strict';
const assert = require('node:assert/strict');
const {randomInt,randomBytes} = require('node:crypto');
const {launch} = require('../../journey_core/browser.cjs');
const {origin,home,start,stop,denySpawn,roles} = require('../jupyterhub/web.cjs');
let stage = 'launch';

async function run(){
  const browser = await launch(origin);
  const nonce=randomBytes(5).toString('hex'), a=randomInt(17,94), b=randomInt(17,94);
  const source=`print("field-${nonce}:", ${a} * ${b})`, expected=`field-${nonce}: ${a*b}`;
  const worker=roles['member-a'];
  const name=`field-${nonce}.ipynb`;
  try {
    stage='login and start'; const p=await home(browser,'member-a');await start(p,worker);
    const network=[]; p.on('response',r=>{const kind=/\/api\/(kernelspecs|kernels|sessions|contents)(?:\/|$)/.exec(new URL(r.url()).pathname)?.[1];if(kind)network.push([kind,r.request().method(),r.status()]);});
    const ws={open:0,recv:0,closed:0,error:0,info:0,execute:0,stream:0}; p.on('websocket',s=>{if(!new URL(s.url()).pathname.endsWith('/channels'))return;ws.open++;s.on('framereceived',({payload})=>{ws.recv++;for(const [type,key] of [['kernel_info_reply','info'],['execute_reply','execute'],['stream','stream']])if(payload.includes(type))ws[key]++;});s.on('close',()=>ws.closed++);s.on('socketerror',()=>ws.error++);});
    stage='create notebook';const launcher=p.locator('.jp-LauncherCard[data-category="Notebook"]').filter({hasText:/Python/i});
    await launcher.first().click();
    const cell=p.locator('.jp-Notebook .jp-CodeCell').first();
    stage='await kernel';try {await p.waitForFunction(()=>/\bIdle\b/.test(document.body.innerText) || [...document.querySelectorAll('[title],[aria-label]')].some(e=>/\bIdle\b/.test([e.title,e.getAttribute('aria-label')].join(' '))),null,{timeout:75000});}catch(e){console.error('Kernel readiness',JSON.stringify({ws,known:await p.evaluate(()=>[...new Set((document.body.innerText+' '+[...document.querySelectorAll('[title]')].map(e=>e.title).join(' ')).match(/kernel (?:starting|idle|busy|disconnected|restarting|unknown|dead)|no kernel|kernel status: \w+|Python 3 \(ipykernel\)|select kernel|\bIdle\b/ig)||[])] )}));throw e;}
    const edit=cell.locator('.cm-content');await edit.click();await p.keyboard.insertText(source);assert.equal(await edit.innerText(),source);
    stage='execute'; await edit.press('Shift+Enter');
    const output=cell.locator('.jp-OutputArea-output pre'); try{await output.filter({hasText:expected}).first().waitFor({timeout:60000});}catch(e){console.error('Execution diagnostic',JSON.stringify({network:network.slice(-12),ws,cells:await p.locator('.jp-CodeCell').count(),sourceTyped:(await edit.innerText()).includes(source),outputNodes:await cell.locator('.jp-OutputArea-output').count(),dialogs:await p.locator('[role=dialog]:visible').count()}));throw e;}
    assert.equal((await output.innerText()).trim(),expected);
    stage='name and save';
    await p.keyboard.press('Control+s');
    const dialog=p.locator('.jp-Dialog:visible');await dialog.waitFor();
    const input=dialog.getByRole('textbox');await input.fill(name);await input.press('Enter');
    stage='saved name';await dialog.waitFor({state:'hidden'});
    try {await p.locator('.jp-DirListing-itemText').filter({hasText:name}).waitFor();}
    catch(e){console.error('Save readback',JSON.stringify({contents:network.filter(n=>n[0]==='contents').slice(-8),notebooks:await p.locator('.jp-DirListing-itemText').allTextContents().then(t=>t.filter(x=>/^(Untitled\d*|field-[a-f0-9]{10})(\.ipynb){1,2}$/.test(x)))}));throw e;}
    const {fresh,savedCell}=await require('./readback.cjs').reopen(p,{worker,name,source,expected},s=>{stage=s;});
    let denial;
    if(['direct','sso'].includes(process.env.PW_HUB_MODE)){
      stage='unallocated login';const denied=await home(browser,'outsider');
      stage='unallocated worker denial';denial=await denySpawn(denied);
      stage='close unallocated browser';await denied.context().close();
    }
    // Use the same login in a Hub tab; an editor's unload dialog must not
    // intercept the stop after the independent saved-output readback.
    stage='clean stop';await stop(await fresh.context().newPage());
    console.log(JSON.stringify({journey:'notebook-saved-execution',mode:process.env.PW_HUB_MODE,worker,file:name,output:expected,executionCount:savedCell.execution_count,unallocated:denial}));
  } finally {await browser.close();}
}
run().catch(e=>{console.error('Notebook failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=require('../../full_stack/failure-step.cjs')('jupyter-notebook',stage);});

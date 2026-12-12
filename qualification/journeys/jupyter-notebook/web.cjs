'use strict';
const assert = require('node:assert/strict');
const {randomInt,randomBytes} = require('node:crypto');
const {launch} = require('../seafile/browser.cjs');
const {origin,home,start,stop,submitSpawn,roles} = require('../jupyterhub/web.cjs');
let stage = 'launch';

async function run(){
  const browser = await launch(origin);
  const nonce=randomBytes(5).toString('hex'), a=randomInt(17,94), b=randomInt(17,94);
  const source=`print("field-${nonce}:", ${a} * ${b})`, expected=`field-${nonce}: ${a*b}`;
  const worker=roles['member-a'];
  const name=`field-${nonce}.ipynb`, path='/user/'+worker+'/api/contents/'+name;
  function documentResponse(r,method){const u=new URL(r.url());return u.origin===origin && u.pathname===path && r.request().method()===method && r.ok();}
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
    stage='stop worker';await stop(p);
    // Keep the ordinary login but not the original tab or notebook editor. Context routing disables the HTTP cache.
    const fresh=await p.context().newPage();await p.close();
    await fresh.goto(origin+'/hub/home');stage='restart worker';
    const readback=fresh.waitForResponse(r=>documentResponse(r,'GET') && new URL(r.url()).searchParams.get('content')!=='0',{timeout:140000});
    readback.catch(()=>{}); // navigation failures are reported by their originating stage
    await start(fresh,worker);stage='reopen notebook';
    await fresh.locator('.jp-DirListing-itemText').filter({hasText:name}).dblclick();
    const doc=(await (await readback).json()).content;
    const joined=v=>Array.isArray(v)?v.join(''):v;
    const matches=doc.cells.filter(c=>c.cell_type==='code'&&joined(c.source)===source);
    assert.equal(matches.length,1);const [savedCell]=matches;
    assert.equal(savedCell.execution_count,1);assert.equal(savedCell.outputs.length,1);
    assert.equal(savedCell.outputs[0].output_type,'stream');assert.equal(savedCell.outputs[0].name,'stdout');
    assert.equal(joined(savedCell.outputs[0].text),expected+'\n');
    const reopened=fresh.locator('.jp-Notebook .jp-CodeCell').first().locator('.jp-OutputArea-output pre');
    await reopened.waitFor(); assert.equal((await reopened.innerText()).trim(),expected);
    let denial;
    if(['direct','sso'].includes(process.env.PW_HUB_MODE)){
      stage='unallocated worker denial';const denied=await home(browser,'outsider');
      const refuse=denied.waitForResponse(r=>{const u=new URL(r.url());return u.origin===origin&&u.pathname.startsWith('/hub/spawn')&&r.status()===403;});
      await submitSpawn(denied);denial=(await refuse).status();await denied.getByText(/no allocated notebook for this principal/i).first().waitFor();
      await denied.context().close();
    }
    stage='clean stop';await stop(fresh);
    console.log(JSON.stringify({journey:'notebook-saved-execution',mode:process.env.PW_HUB_MODE,worker,file:name,output:expected,executionCount:savedCell.execution_count,unallocated:denial}));
  } finally {await browser.close();}
}
run().catch(e=>{console.error('Notebook failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

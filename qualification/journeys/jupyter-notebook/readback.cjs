'use strict';
const assert=require('node:assert/strict');

// Check the persisted cell, not cached UI output.
function savedOutput(doc,source,expected){
  const joined=v=>Array.isArray(v)?v.join(''):v;
  const matches=doc.cells.filter(c=>c.cell_type==='code'&&joined(c.source)===source);
  assert.equal(matches.length,1);const [savedCell]=matches;
  assert.equal(savedCell.execution_count,1);assert.equal(savedCell.outputs.length,1);
  assert.equal(savedCell.outputs[0].output_type,'stream');assert.equal(savedCell.outputs[0].name,'stdout');
  assert.equal(joined(savedCell.outputs[0].text),expected+'\n');
  return savedCell;
}

// Stock reject returns before applying the preference or starting a kernel.
async function declineKernel(fresh,name,doc){
  assert(!Object.hasOwn(doc.metadata,'kernelspec'));
  const dialog=fresh.locator('.jp-Dialog:visible');
  await dialog.waitFor();
  assert.equal(await dialog.locator('.jp-Dialog-header').innerText(),'Select Kernel');
  await dialog.locator('.jp-Dialog-body').getByText(`Select kernel for: "${name}"`,{exact:true}).waitFor();
  const remember=dialog.getByRole('checkbox',{name:'Always start the preferred kernel',exact:true});
  assert.equal(await remember.isChecked(),false);
  const no=dialog.getByRole('button',{name:'No Kernel',exact:true});
  assert.equal(await no.count(),1);
  await no.and(dialog.locator('.jp-Dialog-footer button.jp-mod-reject:not(.jp-mod-accept)')).click({timeout:5000});
  await dialog.waitFor({state:'hidden'});
}

// Reopen from a stopped worker, not from the editor's cached model. Never execute the cell again.
async function reopen(page,{worker,name,source,expected,withoutKernel=false},mark){
  const {origin,start,stop}=require('../jupyterhub/web.cjs');
  const path='/user/'+worker+'/api/contents/'+name;
  mark('stop worker');await stop(page);
  const fresh=await page.context().newPage();await page.close();
  await fresh.goto(origin+'/hub/home');mark('restart worker');
  const readback=fresh.waitForResponse(r=>{
    const u=new URL(r.url());
    return u.origin===origin&&u.pathname===path&&r.request().method()==='GET'&&r.ok()&&u.searchParams.get('content')!=='0';
  },{timeout:140000});
  readback.catch(()=>{});
  await start(fresh,worker);mark('reopen notebook');
  await fresh.locator('.jp-DirListing-itemText').filter({hasText:name}).dblclick();
  const doc=(await (await readback).json()).content;
  const savedCell=savedOutput(doc,source,expected);
  if(withoutKernel)await declineKernel(fresh,name,doc);
  const reopened=fresh.locator('.jp-Notebook .jp-CodeCell').first().locator('.jp-OutputArea-output pre');
  await reopened.waitFor();assert.equal((await reopened.innerText()).trim(),expected);
  await require('../../journey_core/review.cjs')(fresh,origin);
  return {fresh,savedCell};
}
module.exports={reopen,declineKernel};

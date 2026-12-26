'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');

// Accept the two nbformat encodings (string, or an array of lines). No
// trimming away extra output, prompts, errors or additional executions.
function text(value){
  if(typeof value==='string')return value;
  assert(Array.isArray(value)&&value.every(v=>typeof v==='string'));
  return value.join('');
}
function verifyCell(notebook,source,expected){
  const [cell,...rest]=notebook.cells;
  assert.equal(cell.cell_type,'code');
  assert.equal(text(cell.source),source);
  assert.equal(cell.execution_count,1);
  assert.equal(cell.outputs.length,1);
  const [output]=cell.outputs;
  assert.equal(output.output_type,'stream');
  assert.equal(output.name,'stdout');
  assert.equal(text(output.text),expected+'\n');
  for(const other of rest){
    assert.equal(text(other.source),'');
    assert(other.execution_count==null&&!other.outputs?.length);
  }
}
function contents(url,origin,worker,name){
  const u=new URL(url);
  return u.origin===origin&&u.pathname===`/user/${worker}/api/contents/${name}`;
}
async function saving(page,origin,worker,name,source,expected){
  const reply=await page.waitForResponse(r=>r.request().method()==='PUT'&&contents(r.url(),origin,worker,name),{timeout:supervision.limit(60000)});
  assert(reply.ok());
  assert.equal(await reply.finished(),null);
  verifyCell(reply.request().postDataJSON().content,source,expected);
}
async function declineKernel(page,name,notebook){
  // A saved file without a kernel declaration may prompt on open. Only the
  // explicit negative button on that file's own dialog is safe to press.
  assert(!Object.hasOwn(notebook.metadata,'kernelspec'));
  const dialog=page.locator('.jp-Dialog:visible');
  await dialog.waitFor();
  assert.equal(await dialog.locator('.jp-Dialog-header').innerText(),'Select Kernel');
  assert.equal(await dialog.locator('.jp-Dialog-body label').innerText(),`Select kernel for: "${name}"`);
  assert(!await dialog.getByRole('checkbox').isChecked());
  const reject=dialog.getByRole('button',{name:'No Kernel',exact:true});
  assert((await reject.getAttribute('class')).split(/\s+/).includes('jp-mod-reject'));
  await reject.click();
  await dialog.waitFor({state:'hidden'});
}
async function rendered(page,expected){
  const cell=page.locator('.jp-Notebook .jp-CodeCell').first();
  const output=cell.locator('.jp-OutputArea-output[data-mime-type="application/vnd.jupyter.stdout"] pre');
  await output.waitFor({timeout:supervision.limit(60000)});
  assert.equal((await output.innerText()).replace(/\n$/,''),expected);
  await cell.locator('.jp-InputPrompt').filter({hasText:/\[\s*1\s*\]/}).waitFor({timeout:supervision.limit(30000)});
}
async function reopen(previous,{worker,name,source,expected,withoutKernel=false,installed=false},mark){
  const {origin,start,stop}=require('../jupyterhub/web.cjs');
  assert(/^(?:Untitled\d*|field-[0-9a-f]{12})\.ipynb$/.test(name));
  mark('stop worker');
  await stop(previous);
  const page=await previous.context().newPage();
  await previous.close();
  mark('restart worker');
  await page.goto(origin+'/hub/home');
  await start(page,worker);
  mark('reopen notebook');
  // A new workspace cannot satisfy this by replaying a cached notebook tab.
  // Observe the stock front-end's read; do not fetch or execute on its behalf.
  let executed=false;
  page.on('websocket',socket=>socket.on('framesent',({payload})=>{
    if(payload.includes('execute_request'))executed=true;
  }));
  mark('read persisted notebook');
  if(installed)assert.equal(worker,'notelab');
  const workspace=installed?'p0-ca-review':'review-'+name.split('.')[0];
  const [response]=await Promise.all([
    page.waitForResponse(r=>r.request().method()==='GET'&&contents(r.url(),origin,worker,name)&&
      new URL(r.url()).searchParams.get('content')!=='0',{timeout:supervision.limit(60000)}),
    page.goto(`${origin}/user/${worker}/lab/workspaces/${workspace}/tree/${name}`+(installed?'?reset':''),{waitUntil:'domcontentloaded'}),
  ]);
  mark('verify persisted cell');
  assert.equal(response.status(),200);
  const file=await response.json();
  assert.equal(file.type,'notebook');assert.equal(file.path,name);
  verifyCell(file.content,source,expected);
  mark('render persisted output');
  if(withoutKernel)await declineKernel(page,name,file.content);
  else assert.equal(file.content.metadata.kernelspec.language,'python');
  await rendered(page,expected);
  assert(!executed);
  // The mixed Worklane handoff requires this opt-in checkpoint on the
  // reopened output, never the Hub's token settings or a login page.
  await require('../../journey_core/review.cjs')(page,origin);
  assert(!executed);
  return {fresh:page};
}
module.exports={saving,declineKernel,rendered,reopen,verifyCell};

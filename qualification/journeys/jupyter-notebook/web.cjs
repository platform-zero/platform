'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {randomBytes,randomInt}=require('node:crypto');
const {launch}=require('../../journey_core/browser.cjs');
const {origin,home,start,stop,denySpawn,roles}=require('../jupyterhub/web.cjs');
const {saving,rendered,reopen}=require('./readback.cjs');
const failureExit=require('../../full_stack/failure-step.cjs');

function example(nonce=randomBytes(6).toString('hex')){
  assert.match(nonce,/^[a-f0-9]{12}$/);
  const label='field-'+nonce;
  const a=randomInt(10,100),b=randomInt(10,100);
  return {name:label+'.ipynb',source:`print("${label}:", ${a} * ${b})`,expected:`${label}: ${a*b}`};
}
// Only inspect messages on the assigned worker's kernel channel. The stock
// v1 binary wire format has little-endian uint64 offsets for the channel,
// header, parent header, metadata, content and any trailing buffers.
function message(payload){
  if(typeof payload==='string')return JSON.parse(payload);
  assert(Buffer.isBuffer(payload));
  const offset=i=>Number(payload.readBigUInt64LE(i*8)),count=offset(0);
  assert(count>=6&&count<=payload.length/8-1&&offset(1)===(count+1)*8&&offset(count)===payload.length);
  const part=i=>{
    const begin=offset(i),end=offset(i+1);
    assert(begin<end&&end<=payload.length);
    return payload.toString('utf8',begin,end);
  };
  return {channel:part(1),header:JSON.parse(part(2)),parent_header:JSON.parse(part(3)),content:JSON.parse(part(5))};
}
// JupyterLab initializes its execution indicator to idle even before the
// kernel answers. Observe the stock client's channel, never send an RPC.
function watchKernel(page,worker,source){
  const prefix=`/user/${worker}/api/kernels/`,edge=origin.replace(/^https:/,'wss:');
  const requests=new Set();
  let channel,ready=false,uncertain=false,executions=0;
  function frame(sent){return ({payload})=>{
    try{
      const {channel,header,parent_header:parent,content}=message(payload);
      if(channel!=='shell')return;
      if(sent&&header.msg_type==='kernel_info_request'){
        assert(typeof header.msg_id==='string'&&header.msg_id);
        requests.add(header.msg_id);
      }else if(!sent&&header.msg_type==='kernel_info_reply'){
        assert(requests.delete(parent.msg_id)&&content.status==='ok'&&content.language_info.name==='python');
        ready=true;
      }else if(sent&&header.msg_type==='execute_request'){
        assert(ready&&content.code===source&&!content.silent);
        executions++;
      }
    }catch{uncertain=true;}
  };}
  function observe(socket){
    const url=new URL(socket.url());
    if(url.origin!==edge||!url.pathname.startsWith(prefix)||!/^[-\w]+\/channels$/.test(url.pathname.slice(prefix.length)))return;
    if(channel){uncertain=true;return;}
    channel=socket;
    socket.on('close',()=>{uncertain=true;});
    socket.on('socketerror',()=>{uncertain=true;});
    socket.on('framereceived',frame(false));
    socket.on('framesent',frame(true));
  }
  page.on('websocket',observe);
  return {
    async wait(){
      const end=supervision.until(performance.now(),60000);
      while(!ready&&!uncertain&&performance.now()<end)await page.waitForTimeout(100);
      assert(ready&&!uncertain&&performance.now()<end,'missing kernel handshake');
      supervision.verified('witness');
    },
    check(count){assert(ready&&!uncertain&&executions===count,'unexpected kernel activity');},
    detach(){page.off('websocket',observe);},
  };
}
async function executeOnce(page,editor,kernel,source,expected,mark){
  mark('await kernel');
  await kernel.wait();
  mark('kernel idle');
  const indicator=page.locator('.jp-Notebook-ExecutionIndicator:visible');
  await indicator.and(page.locator('[data-status="idle"]')).waitFor({timeout:supervision.limit(60000)});
  mark('editor focus');
  await editor.click();
  await page.keyboard.insertText(source);
  assert.equal(await editor.innerText(),source);
  assert.equal(await indicator.getAttribute('data-status'),'idle');
  assert(await editor.evaluate(node=>node.isConnected&&document.activeElement===node&&node.isContentEditable));
  kernel.check(0);
  mark('execute');
  await page.keyboard.press('Control+Enter');
  mark('execution output');
  await rendered(page,expected);
  mark('execution count');
  kernel.check(1);
}
async function author(page,worker,{name,source,expected},mark){
  const kernel=watchKernel(page,worker,source);
  mark('create notebook');
  const python=page.locator('.jp-LauncherCard[data-category="Notebook"]').filter({hasText:/Python 3/});
  await python.click();
  const editor=page.locator('.jp-NotebookPanel:visible .jp-Notebook .jp-CodeCell .cm-content');
  await editor.waitFor({timeout:supervision.limit(60000)});
  // Name the empty file before execution. The save witness can then insist
  // on the final path, excluding any other document or autosave.
  mark('name and save');
  await editor.click();
  await page.keyboard.press('Control+s');
  const dialog=page.locator('.jp-Dialog:visible').filter({hasText:'Rename file'});
  const input=dialog.getByRole('textbox');
  assert.match(await input.inputValue(),/^Untitled\d*\.ipynb$/);
  await input.fill(name);
  mark('saved name');
  const [checkpoint]=await Promise.all([
    page.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).origin===origin&&
      new URL(r.url()).pathname===`/user/${worker}/api/contents/${name}/checkpoints`),
    dialog.getByRole('button',{name:'Rename and Save',exact:true}).click(),
  ]);
  assert(checkpoint.ok());
  await page.locator('.lm-TabBar-tabLabel').filter({hasText:name}).first().waitFor();
  await executeOnce(page,editor,kernel,source,expected,mark);
  mark('save acknowledgement');
  await Promise.all([saving(page,origin,worker,name,source,expected),page.keyboard.press('Control+s')]);
  kernel.check(1);
  kernel.detach();
}
async function run(mark,nonce){
  const browser=await launch(origin);
  try{
    const worker=roles['member-a'],file=example(nonce);
    mark('login and start');
    const step=require('../../journey_core/progress.cjs').journey('jupyter-notebook.execute-notebook');
    const page=await step('member',()=>home(browser,'member-a'));
    await step('spawn',()=>start(page,worker));
    const installed=nonce!==undefined;
    if(installed){
      // Do not inherit a restored tab or select the first of multiple editors.
      // Only the enrolled, private Notelab layout is reset, never the user's default.
      assert.equal(worker,'notelab');assert.match(nonce,/^[0-9a-f]{12}$/);
      const url=`${origin}/user/${worker}/lab/workspaces/p0-ca-author`;
      const response=await page.goto(url+'?reset',{waitUntil:'domcontentloaded'});
      assert(response?.ok());await page.locator('.jp-DirListing-content').waitFor({timeout:supervision.limit(65000)});
      supervision.verified('authenticated');
      assert.equal(page.url().split(/[?#]/)[0],url);
      assert.equal(await page.locator('.jp-NotebookPanel:visible').count(),0);
    }
    await step('execute-save',()=>author(page,worker,file,mark));
    const {fresh}=await step('reopen',()=>reopen(page,{worker,...file,installed},mark));
    mark('clean stop');
    await step('stop',()=>stop(fresh));
    mark('unallocated login');
    const denied=await home(browser,'outsider');
    mark('unallocated worker denial');
    await step('denial',async()=>assert.equal(await denySpawn(denied),403));step.finish();
    mark('close unallocated browser');
    await denied.context().close();
  }finally{await browser.close();}
}
module.exports={watchKernel,executeOnce,run};
if(require.main===module){
  let stage='launch';
  run(s=>{stage=s;}).catch(()=>{process.exitCode=failureExit('jupyter-notebook',stage);});
}

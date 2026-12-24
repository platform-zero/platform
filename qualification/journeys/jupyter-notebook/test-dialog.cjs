'use strict';
// Isolated DOM control; not a notebook execution or a VM checkpoint.
const assert=require('node:assert/strict');
const {declineKernel,saving,reopen}=require('./readback.cjs');
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {start,origin}=require('../jupyterhub/web.cjs');
const {chromium}=require('playwright-core');
const name='notes.ipynb';
const ui=`<div class="jp-Dialog"><div class="jp-Dialog-header">Select Kernel</div>
 <div class="jp-Dialog-body"><label>Select kernel for: "${name}"</label></div>
 <div class="jp-Dialog-footer"><label><input type="checkbox">Always start the preferred kernel</label>
 <button class="jp-mod-reject">No Kernel</button><button class="jp-mod-accept">Select</button></div></div>`;
async function checkpoint(browser){
  // Exercise the opt-in native handoff against a synthetic, fully intercepted
  // front-end. No live issuer, Hub or application requests leave this context.
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'p0-notebook-'));
  const context=await browser.newContext({serviceWorkers:'block'});
  const old={PW_SITE:process.env.PW_SITE,PW_REVIEW_KIND:process.env.PW_REVIEW_KIND};
  const file='Untitled.ipynb',api='/user/alice/api/contents/'+file;
  const home=`<script>window._jupyterhub_page_loaded=true</script>
    <button onclick="fetch('/hub/stop',{method:'DELETE'})">Stop my server</button>
    <button onclick="document.querySelector('form').hidden=false">Start my server</button>
    <form hidden id="spawn_form" action="/user/alice/lab">Start your assigned notebook server.<button>Spawn</button></form>`;
  const cell={cell_type:'code',source:'print(37)',execution_count:1,outputs:[{name:'stdout',output_type:'stream',text:'37\n'}]};
  let reads=0;
  try{
    process.env.PW_SITE=dir;process.env.PW_REVIEW_KIND='web';
    await context.route('**/*',route=>{
      const u=new URL(route.request().url());
      if(u.origin!==origin)return route.abort();
      const html=body=>route.fulfill({contentType:'text/html',body});
      if(u.pathname==='/hub/home')return html(home);
      if(u.pathname==='/hub/stop')return route.fulfill({status:204});
      if(u.pathname==='/user/alice/lab')return html('<div class="jp-DirListing-content">Ready</div>');
      if(u.pathname===api){
        reads++;
        return route.fulfill({json:{type:'notebook',path:file,content:{metadata:{},cells:[cell]}}});
      }
      if(u.pathname==='/user/alice/lab/workspaces/review-Untitled/tree/'+file)return html(
        `<script>fetch('${api}')</script>`+ui.replace(name,file).replace('class="jp-mod-reject"',
          `class="jp-mod-reject" onclick="this.closest('.jp-Dialog').hidden=true"`)+
        '<div class="jp-Notebook"><div class="jp-CodeCell"><span class="jp-InputPrompt">[1]</span>'+
        '<div class="jp-OutputArea-output" data-mime-type="application/vnd.jupyter.stdout"><pre>37</pre></div></div></div>');
      return route.abort();
    });
    const prior=await context.newPage();
    await reopen(prior,{worker:'alice',name:file,source:cell.source,expected:'37',withoutKernel:true},()=>{});
    assert.equal(reads,1);
    const png=path.join(dir,'review.png');
    assert.equal(fs.statSync(png).mode&0o777,0o600);
    assert.equal(fs.readFileSync(png).subarray(0,8).toString('hex'),'89504e470d0a1a0a');
  }finally{
    for(const [k,v] of Object.entries(old)){if(v===undefined)delete process.env[k];else process.env[k]=v;}
    await context.close();fs.rmSync(dir,{recursive:true,force:true});
  }
}
function packet(frame,binary){
  if(!binary)return JSON.stringify(frame);
  const parts=[frame.channel,frame.header,frame.parent_header,{},frame.content].map(v=>Buffer.from(typeof v==='string'?v:JSON.stringify(v)));
  const offsets=Buffer.alloc(56);offsets.writeBigUInt64LE(6n);
  let pos=offsets.length;
  for(const [i,part] of parts.entries()){offsets.writeBigUInt64LE(BigInt(pos),8*(i+1));pos+=part.length;}
  offsets.writeBigUInt64LE(BigInt(pos),48);
  return Buffer.concat([offsets,...parts]);
}
async function execution(){
  const {EventEmitter}=require('node:events');
  const {watchKernel,executeOnce}=require('./web.cjs');
  for(const mode of ['delayed','binary','other-worker','bad-parent','not-python','error','malformed','lost-focus','busy','lost-key','wrong-code','duplicate','no-request','disconnected']){
    const page=new EventEmitter(),ws=new EventEmitter(),source='print(37)',stages=[];
    const kernel=watchKernel(page,'alice',source);
    const socketOrigin=origin.replace(/^https:/,'wss:');
    ws.url=()=>`${socketOrigin}/user/${mode==='other-worker'?'bob':'alice'}/api/kernels/abc-123/channels?session_id=1`;
    page.emit('websocket',ws);
    function send(direction,type,content={},parent={}){
      const frame={channel:'shell',header:{msg_type:type,msg_id:'info'},parent_header:parent,content};
      ws.emit(direction,{payload:packet(frame,mode==='binary')});
    }
    send('framesent','kernel_info_request');
    let waits=0,keys=0,inserted=0;
    page.waitForTimeout=async()=>{
      assert.equal(++waits,1);assert.equal(keys+inserted,0);
      if(mode==='malformed')ws.emit('framereceived',{payload:Buffer.alloc(22)});
      send('framereceived','kernel_info_reply',{status:mode==='error'?'error':'ok',language_info:{name:mode==='not-python'?'julia':'python'}},{msg_id:mode==='bad-parent'?'different':'info'});
      if(mode==='disconnected')ws.emit('close');
    };
    const control={and(){return this;},first(){return this;},filter(){return this;},locator(){return this;},waitFor:async()=>{},innerText:async()=>'37',getAttribute:async()=>mode==='busy'?'busy':'idle'};
    const editor={click:async()=>{},innerText:async()=>source,evaluate:async()=>mode!=='lost-focus'};
    page.locator=()=>control;
    page.keyboard={insertText:async s=>{assert.equal(s,source);inserted++;},press:async key=>{
      assert.equal(key,'Control+Enter');keys++;
      if(mode!=='no-request')send('framesent','execute_request',{code:mode==='wrong-code'?'print(38)':source});
      if(mode==='duplicate')send('framesent','execute_request',{code:source});
      if(mode==='lost-key')throw Error('uncertain');
    }};
    const run=executeOnce(page,editor,kernel,source,'37',s=>stages.push(s));
    if(['delayed','binary'].includes(mode))await run;else await assert.rejects(run);
    assert.equal(keys,Number(['delayed','binary','lost-key','wrong-code','duplicate','no-request'].includes(mode)),mode);
    assert.equal(stages.filter(s=>s==='execute').length,keys);
    kernel.detach();assert.equal(page.listenerCount('websocket'),0);
  }
}
async function check(){
  await execution();
  const output={output_type:'stream',name:'stdout',text:'ok\n'};
  const cell={cell_type:'code',source:'code',execution_count:1,outputs:[output]};
  for(const [file,method,success,content,accepted] of [[name,'PUT',true,cell,true],['Untitled1.ipynb','PUT',true,cell,false],
    [name,'PATCH',true,cell,false],['other.ipynb','PUT',true,cell,false],[name,'PUT',false,cell,false],
    [name,'PUT',true,{...cell,outputs:[]},false],[name,'PUT',true,{...cell,execution_count:2},false],
    [name,'PUT',true,{...cell,source:'different'},false],[name,'PUT',true,{...cell,outputs:[output,output]},false],
    [name,'PUT',true,{...cell,outputs:[{...output,name:'stderr'}]},false],
    [name,'PUT',true,{...cell,source:['code'],outputs:[{...output,text:['ok\n']}]},true]]){
    const response={url:()=>`${origin}/user/alice/api/contents/${file}`,ok:()=>success,finished:async()=>null,
      request:()=>({method:()=>method,postDataJSON:()=>({content:{cells:[content]}})})};
    const page={waitForResponse:async match=>{assert(match(response));return response;}};
    const ack=saving(page,origin,'alice',name,'code','ok');
    if(accepted)await ack;else await assert.rejects(ack);
  }
  let grants=0,submitted=false,ticks=0;
  const p={on(){},locator:()=>({first(){return this;},click:async()=>{submitted=true;},waitFor:async()=>{}}),
    getByText:()=>({waitFor:async()=>{}}),getByRole:()=>({isVisible:async()=>true,click:async()=>{if(submitted)grants++;}}),
    waitForTimeout:async()=>{ticks++;},url:()=>origin+(ticks<3?'/hub/api/oauth2/authorize':'/user/alice/lab')};
  await start(p,'alice');assert.equal(grants,1);
  const browser=await chromium.launch({executablePath:'/usr/bin/chromium',headless:true,chromiumSandbox:true});
  try{
    await checkpoint(browser);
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
if(require.main===module)check().then(()=>console.log('PASS: one consent, reopened native checkpoint, native dialog and six refusals')).catch(e=>{console.error(e.name,e.stack.split('\n').find(s=>s.includes('test-dialog.cjs')));process.exitCode=1;});

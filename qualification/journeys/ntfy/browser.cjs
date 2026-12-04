'use strict';
const {launch,session,ntfy}=require('../seafile/browser.cjs');
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const {execFileSync}=require('node:child_process');
const site=process.env.PW_SITE, topic='webservices-alerts';
let stage='start';
async function actor(browser,role){
  const statePath=path.join(site,role+'-enrollment');
  const state=fs.existsSync(statePath)?JSON.parse(fs.readFileSync(statePath)):{};
  const s=await session(browser,role,state,ntfy);
  // Fresh browser contexts require the changed password and TOTP; store only in the private fixture tmpfs.
  fs.writeFileSync(statePath,JSON.stringify(state),{mode:0o600});return s;
}
async function poll(page,role,event){
  const grant=fs.readFileSync(path.join(site,role+'-token'),'utf8');
  const token=/^personal-token=(tk_[A-Za-z0-9]{29})$/m.exec(grant);assert.ok(token);
  assert.equal(new URL(page.url()).origin,ntfy);await page.getByLabel('Topic',{exact:true}).fill(topic);
  await page.getByLabel('Personal ntfy token').fill(token[1]);
  const [reply]=await Promise.all([page.waitForResponse(r=>r.url()===ntfy+'/'+topic+'/json?poll=1'),page.getByRole('button',{name:'Read cached messages'}).click()]);
  const result=page.locator('#result');
  if(role==='subscriber'){
    assert.equal(reply.status(),200);await result.filter({hasText:event.message}).waitFor();
    const rows=(await result.innerText()).trim().split('\n').map(s=>JSON.parse(s));
    const matches=rows.filter(r=>r.id===event.id);assert.equal(matches.length,1);const m=matches[0];
    assert.equal(m.topic,topic);assert.equal(m.message,event.message);assert.equal(m.title,event.title);assert.equal(m.event,'message');
  }else{
    assert.equal(reply.status(),403);
    // The browser edge can return a bodyless 403. Prove the native topic ACL separately
    // with the same visitor's original token, never treating a generic edge refusal as that evidence.
    execFileSync('python3',[path.join(__dirname,'native_denial.py')],{timeout:20000});
    await page.getByText('Access refused or session expired.',{exact:true}).waitFor();assert.ok(!(await result.innerText()).includes(event.message));
  }
  assert.equal(await page.getByLabel('Personal ntfy token').inputValue(),''); return reply.status();
}
async function run(){
  const start=performance.now(), browser=await launch(ntfy);
  try{
    if(process.argv[2]==='history'){
      const event=JSON.parse(fs.readFileSync(path.join(site,'android-event.json'))); stage='fresh subscriber history';
      const {page}=await actor(browser,'subscriber');await poll(page,'subscriber',event);console.log(JSON.stringify({historyId:event.id}));return;
    }
    stage='anonymous';const context=await browser.newContext();const anon=await context.newPage();const url=ntfy+'/'+topic+'/json?poll=1';
    const response=anon.waitForResponse(r=>r.url()===url);
    try{await anon.goto(url);}catch(e){if(!e.message.includes('ERR_HTTP_RESPONSE_CODE_FAILURE'))throw e;}
    assert.equal((await response).status(),401);await context.close();
    stage='publish';const event=JSON.parse(execFileSync('python3',[path.join(__dirname,'publisher.py')],{encoding:'utf8'}));
    stage='subscriber';const reader=await actor(browser,'subscriber');await poll(reader.page,'subscriber',event);await reader.context.close();
    stage='visitor';const visitor=await actor(browser,'visitor');await poll(visitor.page,'visitor',event);await visitor.context.close();
    console.log(JSON.stringify({journey:'ntfy-web',result:'pass',id:event.id,subscriber:200,visitor:403,anonymous:401,chromium:browser.version(),seconds:+((performance.now()-start)/1000).toFixed(1)}));
  }finally{await browser.close();}
}
run().catch(e=>{const where=String(e.stack).match(/(?:ntfy\/browser|seafile\/browser)\.cjs:\d+/);console.error('FAIL '+stage+' at '+(where?.[0]||'startup'));process.exitCode=1;});

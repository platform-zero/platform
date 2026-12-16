'use strict';
// Browser half of the Android handoff. A private stdio pipe carries commands, never credentials.
const {randomBytes,randomUUID} = require('node:crypto');
const handoff=require('./phone-state.cjs');
const readline = require('node:readline');
const assert = require('node:assert/strict');
const {launch,session,openNewLibrary,uploadFiles,openLibraryShare,removeLibraryShare,fileAddress,files} = require('./browser.cjs');
const {verifyFile,readDownload,hash:sum}=require('./readback.cjs');
const link=(p,n)=>p.getByRole('link',{name:n,exact:true});
const text=(p,n)=>p.getByText(n,{exact:true});
const btn=(p,n)=>p.getByRole('button',{name:n,exact:true});
async function main(){
  const browser=await launch(), state={}, id=randomUUID().slice(0,12);
  const fixture={down:'Web-'+id, up:'Phone-'+id, file:'proof-'+id+'.txt', uncached:'fresh-'+id+'.txt', upload:'mobile-'+id+'.txt'};
  const bytes=randomBytes(128).toString('hex')+'\n';
  const grants={},urls={},people={owner:state,reader:{},outsider:{}}; let writer, previewUrl;
  const sso=process.env.PW_FILES_MODE==='sso';
  // Chrome consumed a newer TOTP window than this browser's enrollment.
  // Wait for a fresh code before submitting once in an independent context.
  const afterPhone=role=>session(browser,role,sso?handoff.browser(role,people[role]):people[role]);
  async function library(name,seed){
    await writer.goto(files+'/my-libs/');
    await openNewLibrary(writer);
    const dialog=writer.getByRole('dialog'); await dialog.locator('input[type=text]').first().fill(name); await btn(dialog,'Submit').click();
    const repo=link(writer,name); await repo.click(); urls[name]=writer.url();
    if(seed){
      const picker=await uploadFiles(writer);
      await picker.setFiles([fixture.file,fixture.uncached].map((n,i)=>({name:n,mimeType:'text/plain',buffer:Buffer.from(i?'uncached '+id:bytes)})));
      await link(writer,fixture.file).waitFor(); await link(writer,fixture.uncached).waitFor();
      previewUrl=new URL(await link(writer,fixture.file).getAttribute('href'),files).href;
    }
    await writer.goto(files+'/my-libs/');
    const open=()=>openLibraryShare(writer,name);
    await open(); const panel=writer.locator('#share-to-user-panel'); await text(panel,'Search users...').click();
    const email=fileAddress('reader'); const nick=email.split('@')[0];
    await writer.getByPlaceholder('Search users',{exact:true}).fill(email); await writer.getByRole('option').filter({hasText:nick}).click();
    await panel.locator('.permission-editor__control').click(); await writer.locator('.permission-editor__option').filter({hasText:/^Read-Only/}).click();
    await btn(panel,'Submit').click(); const grant=panel.locator('.share-list-container tr').filter({hasText:nick}); await text(grant,'Read-Only').waitFor();
    await btn(writer,'Close').click(); grants[name]=async()=>{await writer.goto(files+'/my-libs/');await open();await removeLibraryShare(grant);};
  }
  const remaining=['prepare','outsider','revoke','verify'];
  try{for await(const line of readline.createInterface({input:process.stdin})){
    const cmd=JSON.parse(line); let result;
    if(!remaining.length||cmd.action!==remaining.shift())throw Error('unexpected handoff order');
    if(cmd.action==='prepare'){
      writer=(await session(browser,'owner',state)).page; await library(fixture.down,true);await library(fixture.up,false);
      if(sso){
        for(const role of ['reader','outsider']){const fresh=await session(browser,role,people[role]);await fresh.context.close();}
        for(const role of Object.keys(people))handoff.offer(role,people[role]);
      }
      result={...fixture,sha256:sum(bytes)};
    }else if(cmd.action==='outsider'){
      const {page,context}=await afterPhone('outsider'); await page.goto(previewUrl);
      assert.equal(page.url(),previewUrl); await text(page,'Unable to view file').waitFor(); await context.close();
      await writer.goto(urls[fixture.down]); await verifyFile(writer,fixture.file,sum(bytes)); result={denied:true,unchanged:true};
    }else if(cmd.action==='revoke'){await grants[fixture.down]();result={revoked:true};}
    else if(cmd.action==='verify'){
      const {page}=await afterPhone('reader'); if(!(await link(page,'Shared with me').isVisible()))await page.getByLabel('Unfold',{exact:true}).first().click();
      await link(page,'Shared with me').click();await link(page,fixture.up).click();
      result={sha256:(await readDownload(page,fixture.upload)).digest};
    }else throw Error('unknown step');
    console.log(JSON.stringify(result));
  }
  assert.equal(remaining.length,0);
  }finally{await browser.close();}
}
main().catch(e=>{const where=String(e.stack).match(/(?:browser|paired-web)\.cjs:\d+/);console.error('Browser handoff failed at '+(where?.[0]||'startup'));process.stdin.destroy();process.exitCode=1;});

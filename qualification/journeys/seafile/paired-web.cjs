'use strict';
// Browser half of the Android handoff. A private stdio pipe carries commands, never credentials.
const {randomBytes,randomUUID} = require('node:crypto');
const handoff=require('./phone-state.cjs');
const readline = require('node:readline');
const assert = require('node:assert/strict');
const {launch,session,openNewLibrary,uploadFiles,files} = require('./browser.cjs');
const {grantReader,revokeReader}=require('./grant.cjs');
const {libraryId}=require('./share-readback.cjs');
const mark=require('../../full_stack/client-stage.cjs').clientMarker('seafile');
const steps=new Map(require('../../full_stack/failure-steps.json').seafile);
const {verifyFile,readDownload,hash:sum}=require('./readback.cjs');
const link=(p,n)=>p.getByRole('link',{name:n,exact:true});
const text=(p,n)=>p.getByText(n,{exact:true});
const btn=(p,n)=>p.getByRole('button',{name:n,exact:true});
const fs=require('node:fs'),{join}=require('node:path');
const local=name=>join(process.env.PW_SITE,name);
async function main(){
  const returning=process.env.PW_CA_RETURN_PHONE;
  const g=returning?JSON.parse(fs.readFileSync(local('grant.json'),'utf8')):null;
  if(returning){
    assert.equal(returning,'seafile.phone-transfer');assert.equal(g.binding.journey,returning);
    assert.equal(process.env.PW_CASE_ROSTER,'files-phone');assert.equal(process.env.PW_FILES_MODE,'sso');assert(!process.env.PW_CA_FRESH);
    assert.match(g.tag,/^[a-f0-9]{12}$/);
  }
  const browser=await launch(), state={}, id=g?g.tag:randomUUID().slice(0,12);
  const fixture={down:'Web-'+id, up:'Phone-'+id, file:'proof-'+id+'.txt', uncached:'fresh-'+id+'.txt', upload:'mobile-'+id+'.txt'};
  const bytes=randomBytes(128).toString('hex')+'\n';
  const grants={},urls={},people={owner:state,reader:{},outsider:{}}; let writer, previewUrl;
  const sso=process.env.PW_FILES_MODE==='sso';
  if(g)for(const [i,role] of Object.keys(people).entries()){
    assert.equal(g[role].user,'phonefiles'+(role==='owner'?'writer':role));assert.equal(g[role].subject,g.binding.subjects[i]);
    Object.assign(people[role],g[role],{returning:true,singleLogin:true});
  }
  // Chrome consumed a newer TOTP window than this browser's enrollment.
  // Wait for a fresh code before submitting once in an independent context.
  const afterPhone=role=>session(browser,role,sso?handoff.browser(role,people[role]):people[role]);
  async function library(name,seed){
    mark(seed?'share-download-library':'share-upload-library');
    await writer.goto(files+'/my-libs/');
    await openNewLibrary(writer);
    const dialog=writer.getByRole('dialog'); await dialog.locator('input[type=text]').first().fill(name); await btn(dialog,'Submit').click();
    const repo=link(writer,name);
    await repo.click();
    await writer.waitForURL(u=>u.origin===files&&u.pathname.startsWith('/library/')&&decodeURIComponent(u.pathname).endsWith('/'+name+'/'));
    urls[name]=writer.url();
    if(seed){
      mark('share-upload-files');
      const picker=await uploadFiles(writer);
      await picker.setFiles([fixture.file,fixture.uncached].map((n,i)=>({name:n,mimeType:'text/plain',buffer:Buffer.from(i?'uncached '+id:bytes)})));
      await link(writer,fixture.file).waitFor(); await link(writer,fixture.uncached).waitFor();
      previewUrl=new URL(await link(writer,fixture.file).getAttribute('href'),files).href;
    }
    const grant=await grantReader(writer,name,urls[name],step=>mark('share-'+steps.get(step)));
    await btn(writer,'Close').click();
    grants[name]=()=>revokeReader(writer,name,urls[name],grant,mark);
  }
  const remaining=['prepare','outsider','revoke','verify'];
  try{for await(const line of readline.createInterface({input:process.stdin})){
    const cmd=JSON.parse(line); let result;
    if(!remaining.length||cmd.action!==remaining.shift())throw Error('unexpected handoff order');
    if(cmd.action==='prepare'){
      mark('share-owner');
      writer=(await session(browser,'owner',state)).page; await library(fixture.down,true);await library(fixture.up,false);
      if(g){
        mark('share-handoff');handoff.offer('owner',state);
        for(const role of ['reader','outsider'])handoff.installed(role,people[role]);
      }else if(sso){
        for(const role of ['reader','outsider']){
          mark('share-'+role);
          const fresh=await session(browser,role,people[role]);await fresh.context.close();
        }
        mark('share-handoff');
        for(const role of Object.keys(people))handoff.offer(role,people[role]);
      }
      result={...fixture,repo:libraryId(files,urls[fixture.down]),sha256:sum(bytes)};
    }else if(cmd.action==='outsider'){
      const {page,context}=await afterPhone('outsider'); await page.goto(previewUrl);
      assert.equal(page.url(),previewUrl); await text(page,'Unable to view file').waitFor(); await context.close();
      await writer.goto(urls[fixture.down]); await verifyFile(writer,fixture.file,sum(bytes)); result={denied:true,unchanged:true};
    }else if(cmd.action==='revoke'){await grants[fixture.down]();result={revoked:true};}
    else if(cmd.action==='verify'){
      const {page}=await afterPhone('reader'); if(!(await link(page,'Shared with me').isVisible()))await page.getByLabel('Unfold',{exact:true}).first().click();
      await link(page,'Shared with me').click();await link(page,fixture.up).click();
      result={sha256:(await readDownload(page,fixture.upload)).digest};
      if(g){
        mark('share-withdraw-upload');await grants[fixture.up]();
        fs.writeFileSync(local('library.id'),[fixture.down,fixture.up].map(n=>libraryId(files,urls[n])).join('\n'),{flag:'wx',mode:0o600});
      }
    }else throw Error('unknown step');
    console.log(JSON.stringify(result));
  }
  assert.equal(remaining.length,0);
  }finally{await browser.close();}
}
main().catch(e=>{const where=String(e.stack).match(/(?:browser|paired-web)\.cjs:\d+/);console.error('Browser handoff failed at '+(where?.[0]||'startup'));process.stdin.destroy();process.exitCode=1;});

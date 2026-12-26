'use strict';
const assert = require('node:assert/strict');
const {randomBytes, randomUUID} = require('node:crypto');
const {launch, session, openNewLibrary, uploadFiles, newFolder, noWriteControls, files, issuer} = require('./browser.cjs');
const {grantReader,revokeReader} = require('./grant.cjs');
const {libraryId}=require('./share-readback.cjs');
const {hash,verifyFile} = require('./readback.cjs');
const text = (p,name)=>p.getByText(name,{exact:true});
const link = (p,name)=>p.getByRole('link',{name,exact:true});
const button = (p,name)=>p.getByRole('button',{name,exact:true});
let stage;
const mark=require('../../full_stack/client-stage.cjs').clientMarker('seafile');
const stages=new Map(require('../../full_stack/failure-steps.json').seafile);
function step(s) { stage = s; mark(stages.get(s));console.log(s); }

async function denied(p, preview, downloadUrl) {
  const downloads=[];p.on('download',d=>downloads.push(d));
  await p.goto(preview);
  assert.equal(p.url(),preview,'must deny at the file, not redirect to sign-in');
  await text(p,'Unable to view file').waitFor(); // Seahub renders its permission error as HTML with HTTP 200.
  const response = await p.goto(downloadUrl);
  assert.equal(p.url(),downloadUrl);
  assert.equal(response.status(),403,'file server did not refuse download');
  await text(p,'Permission denied.').waitFor();
  assert.equal(downloads.length,0);
  return response.status();
}
async function run(grantData=null) {
  if(grantData)assert.match(grantData.tag,/^[a-f0-9]{12}$/);
  const start = performance.now(), id = grantData?grantData.tag:randomUUID(), library = `Browser ${id}`, filename = `proof-${id}.txt`;
  const payload = Buffer.from(randomBytes(128).toString('hex')+'\n');
  const cold=`cold-${id}.txt`,other=Buffer.from(randomBytes(128).toString('hex')+'\n');
  const browser = await launch(), accounts = {owner:{},reader:{},outsider:{}};
  if(grantData)for(const role of Object.keys(accounts))accounts[role]={...grantData[role],returning:true,singleLogin:true};
  try {
    step('Writer signs in and creates a private library');
    const {page:writer,context:ownerContext} = await session(browser,'owner',accounts.owner);
    await openNewLibrary(writer);
    const dialog = writer.getByRole('dialog');
    await dialog.locator('input[type=text]').first().fill(library); await button(dialog,'Submit').click();
    const repo = link(writer,library); await repo.click();
    const picker = await uploadFiles(writer);
    const op=require('../../journey_core/progress.cjs').journey('seafile.share-revoke');
    await op('upload',()=>picker.setFiles([[filename,payload],[cold,other]].map(([name,buffer])=>({name,mimeType:'text/plain',buffer}))));
    await link(writer,filename).waitFor();await link(writer,cold).waitFor();
    const resource = new URL(await link(writer,filename).getAttribute('href'),files).href;
    assert.equal(new URL(resource).origin,files);
    const libraryUrl = writer.url(),rid=libraryId(files,libraryUrl);
    const coldPreview=new URL(await link(writer,cold).getAttribute('href'),files);
    assert.equal(new URL(resource).pathname,`/lib/${rid}/file/${filename}`);
    assert.equal(coldPreview.origin,files);assert.equal(coldPreview.pathname,`/lib/${rid}/file/${cold}`);
    step('Writer grants a read-only user share');
    const grant=await op('grant',()=>grantReader(writer,library,libraryUrl,step));
    step('Reader independently downloads the shared file');
    const {page:reader,context:readerContext} = await session(browser,'reader',accounts.reader);
    if (!(await link(reader,'Shared with me').isVisible())) await reader.getByLabel('Unfold',{exact:true}).first().click();
    await link(reader,'Shared with me').click(); await link(reader,library).click(); await link(reader,filename).waitFor();
    await op('download',()=>verifyFile(reader,filename,hash(payload)));
    await noWriteControls(reader);
    await require('../../journey_core/review.cjs')(writer,files);
    step('Read-only permission is enforced on a pending change');
    // A normal UI race: the reader opens a new-folder dialog while writable, then loses write access.
    async function permission(label) {
      await grant.hover(); await grant.getByLabel('Edit',{exact:true}).click();
      await grant.locator('.permission-editor__control').click();
      await writer.locator('.permission-editor__option').filter({hasText:new RegExp('^'+label)}).click();
      await text(grant,label).waitFor();
    }
    await op('upgrade',()=>permission('Read-Write')); await reader.reload();
    await newFolder(reader);
    const folder = 'denied-'+id, pending = reader.getByRole('dialog');
    await pending.getByLabel('Name',{exact:true}).fill(folder); await op('downgrade',()=>permission('Read-Only'));
    const [write] = await Promise.all([reader.waitForResponse(r=>{
      const u=new URL(r.url());
      return r.request().method()==='POST' && r.request().frame()===reader.mainFrame() && u.origin===files &&
        u.pathname.split('/').includes(rid) && u.searchParams.getAll('p').join('\0')==='/'+folder;
    }),button(pending,'Submit').click()]);
    assert.equal(write.status(),403,'read-only reader created a folder');
    const authorized = await reader.goto(resource); assert.equal(authorized.status(),200); assert.equal(reader.url(),resource);
    const downloadUrl = await reader.locator('a[href*="/repos/"][href*="op=download"]').first().getAttribute('href');
    const dl = new URL(downloadUrl,files); assert.equal(dl.origin,files); assert.equal(dl.search,'?op=download');
    assert.ok(dl.pathname.endsWith(`/repos/${rid}/files/${filename}/`));
    step('Outsider is refused at the same file');
    const {page:outsider} = await session(browser,'outsider',accounts.outsider);
    const outsiderStatus = await denied(outsider,resource,dl.href);
    step('Writer revokes the grant; reader makes a fresh request');
    await readerContext.close(); await op('revoke',()=>revokeReader(writer,library,libraryUrl,grant));
    const nextReader={...accounts.reader,submitted:false,otpSubmitted:false};
    const {page:fresh} = await session(browser,'reader',nextReader);
    const revokedStatus = await op('revoked',()=>denied(fresh,resource,dl.href));op.finish();
    const coldDownload=new URL(dl);coldDownload.pathname=dl.pathname.replace(filename,cold);
    await denied(fresh,coldPreview.href,coldDownload.href);
    await writer.goto(libraryUrl); await verifyFile(writer,filename,payload);await verifyFile(writer,cold,other);
    assert.equal(await link(writer,folder).count(),0,'denied write persisted');
    let controls;
    if (process.env.PW_FILES_MODE==='sso') {
      step('Files native login is refused; issuer and app sign out independently');
      const password=await writer.evaluate(async()=> (await fetch('/accounts/login/',{method:'POST'})).status);
      assert.equal(password,403);
      const account=issuer+'/realms/p0v3/account/';
      await writer.goto(files+'/accounts/logout/');
      assert((await ownerContext.cookies(account)).some(c=>c.name==='KEYCLOAK_SESSION'));
      const warm=await session(browser,'owner',accounts.owner,files,false,ownerContext);
      assert.equal(warm.oidc.passwordPosts,0);
      await warm.page.goto(libraryUrl);await verifyFile(warm.page,filename,hash(payload));
      const issuerUI=require('../keycloak/web.cjs');
      if(process.env.PW_SHARED_ISSUER_LOGOUT==='1')await issuerUI.clientLogout(ownerContext,'seafile-web');
      else{const issuerPage=await ownerContext.newPage();await issuerPage.goto(account);await issuerUI.logout(issuerPage);}
      await warm.page.goto(libraryUrl);await verifyFile(warm.page,filename,hash(payload));
      await warm.page.goto(files+'/accounts/logout/');await warm.page.goto(files+'/oauth/login/');
      await warm.page.locator('#password').waitFor();assert.equal(new URL(warm.page.url()).origin,issuer);
      controls={password,warmCallback:warm.oidc.callback,warmPasswordPosts:0,separateLogout:true};
    }
    if(grantData)return rid;
    console.log(JSON.stringify({journey:'seafile-private-browser-share',result:'pass',chromium:browser.version(), controls,
      playwright:require('playwright-core/package.json').version,sha256:hash(payload),writeStatus:write.status(),outsiderStatus,revokedStatus,seconds:Math.round((performance.now()-start)/100)/10}));
  } finally { await browser.close(); }
}
if (require.main === module) run().catch(e=>{
  // Playwright call logs can contain form contents and action-token URLs. Report the source line instead.
  const location = String(e.stack).split('\n').find(line=>/at .*\((?:.*\/)?(?:browser|journey)\.cjs:\d+/.test(line));
  console.error(`FAIL: ${stage || 'launch'} (${e.name}, ${location?.match(/(?:browser|journey)\.cjs:\d+/)?.[0] || 'no frame'})`); process.exitCode=require('../../full_stack/failure-step.cjs')('seafile',stage);
});
module.exports = {run};

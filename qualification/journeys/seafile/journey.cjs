'use strict';
const assert = require('node:assert/strict');
const {randomBytes, randomUUID, createHash} = require('node:crypto');
const fs = require('node:fs/promises');
const {launch, session, openNewLibrary, uploadFiles, downloadFile, openLibraryShare, removeLibraryShare, newFolder, noWriteControls, files, fileAddress} = require('./browser.cjs');
const hash = b=>createHash('sha256').update(b).digest('hex');
const text = (p,name)=>p.getByText(name,{exact:true});
const link = (p,name)=>p.getByRole('link',{name,exact:true});
const button = (p,name)=>p.getByRole('button',{name,exact:true});
let stage;
function step(s) { stage = s; console.log(s); }

async function download(p, filename) {
  const download = await downloadFile(p,filename);
  const bytes = await fs.readFile(await download.path()); await download.delete();
  return hash(bytes);
}
async function denied(p, preview, downloadUrl) {
  await p.goto(preview);
  assert.equal(p.url(),preview,'must deny at the file, not redirect to sign-in');
  await text(p,'Unable to view file').waitFor(); // Seahub renders its permission error as HTML with HTTP 200.
  const response = await p.goto(downloadUrl);
  assert.equal(p.url(),downloadUrl);
  assert.equal(response.status(),403,'file server did not refuse download');
  await text(p,'Permission denied.').waitFor();
  return response.status();
}
async function run() {
  const start = performance.now(), id = randomUUID(), library = `Browser ${id}`, filename = `proof-${id}.txt`;
  const payload = Buffer.from(randomBytes(128).toString('hex')+'\n');
  const browser = await launch(), accounts = {owner:{},reader:{},outsider:{}};
  try {
    step('Writer signs in and creates a private library');
    const {page:writer,context:ownerContext} = await session(browser,'owner',accounts.owner);
    await openNewLibrary(writer);
    const dialog = writer.getByRole('dialog');
    await dialog.locator('input[type=text]').first().fill(library); await button(dialog,'Submit').click();
    const repo = link(writer,library); await repo.click();
    const picker = await uploadFiles(writer);
    await picker.setFiles({name:filename,mimeType:'text/plain',buffer:payload});
    await link(writer,filename).waitFor();
    const resource = new URL(await link(writer,filename).getAttribute('href'),files).href;
    assert.equal(new URL(resource).origin,files);
    const libraryUrl = writer.url();
    step('Writer grants a read-only user share');
    await writer.goto(files+'/my-libs/');
    step('Open the library share panel');
    await openLibraryShare(writer,library);
    const panel = writer.locator('#share-to-user-panel');
    await text(panel,'Search users...').click();
    const readerEmail = fileAddress('reader');
    await writer.getByPlaceholder('Search users',{exact:true}).fill(readerEmail);
    // The full roster has both filesreader and phonefilesreader. A substring
    // match can select the wrong account or make a stock menu ambiguous.
    const nick = readerEmail.split('@')[0]; assert.match(nick,/^[a-z0-9-]+$/);
    const readerLabel = new RegExp(`(?:^|[^a-z0-9._+-])${nick}(?=$|[^a-z0-9._+-])`, 'i');
    step('Select the exact admitted recipient');
    await writer.getByRole('option').filter({hasText:readerLabel}).click();
    step('Choose native Read-Only permission');
    await panel.locator('.permission-editor__control').click();
    await writer.locator('.permission-editor__option').filter({hasText:/^Read-Only/}).click();
    step('Submit the native share');
    await button(panel,'Submit').click();
    step('Read the native grant row');
    const grant = panel.locator('.share-list-container tr').filter({hasText:readerLabel});
    await text(grant,'Read-Only').waitFor();
    step('Reader independently downloads the shared file');
    const {page:reader,context:readerContext} = await session(browser,'reader',accounts.reader);
    if (!(await link(reader,'Shared with me').isVisible())) await reader.getByLabel('Unfold',{exact:true}).first().click();
    await link(reader,'Shared with me').click(); await link(reader,library).click(); await link(reader,filename).waitFor();
    assert.equal(await download(reader,filename),hash(payload));
    await noWriteControls(reader);
    step('Read-only permission is enforced on a pending change');
    // A normal UI race: the reader opens a new-folder dialog while writable, then loses write access.
    async function permission(label) {
      await grant.hover(); await grant.getByLabel('Edit',{exact:true}).click();
      await grant.locator('.permission-editor__control').click();
      await writer.locator('.permission-editor__option').filter({hasText:new RegExp('^'+label)}).click();
      await text(grant,label).waitFor();
    }
    await permission('Read-Write'); await reader.reload();
    await newFolder(reader);
    const folder = 'denied-'+id, pending = reader.getByRole('dialog');
    await pending.getByLabel('Name',{exact:true}).fill(folder); await permission('Read-Only');
    const [write] = await Promise.all([reader.waitForResponse(r=>r.request().method()==='POST' && new URL(r.url()).origin===files && new URL(r.url()).searchParams.get('p')==='/'+folder),button(pending,'Submit').click()]);
    assert.equal(write.status(),403,'read-only reader created a folder');
    const authorized = await reader.goto(resource); assert.equal(authorized.status(),200); assert.equal(reader.url(),resource);
    const downloadUrl = await reader.locator('a[href*="/repos/"][href*="op=download"]').first().getAttribute('href');
    const dl = new URL(downloadUrl,files); assert.equal(dl.origin,files); assert.equal(dl.search,'?op=download');
    assert.ok(dl.pathname.endsWith('/files/'+filename+'/'));
    step('Outsider is refused at the same file');
    const {page:outsider} = await session(browser,'outsider',accounts.outsider);
    const outsiderStatus = await denied(outsider,resource,dl.href);
    step('Writer revokes the grant; reader makes a fresh request');
    await readerContext.close(); await removeLibraryShare(grant);
    const {page:fresh} = await session(browser,'reader',accounts.reader);
    const revokedStatus = await denied(fresh,resource,dl.href);
    await writer.goto(libraryUrl); assert.equal(await download(writer,filename),hash(payload),'owner copy changed');
    assert.equal(await link(writer,folder).count(),0,'denied write persisted');
    let controls;
    if (process.env.PW_FILES_MODE==='sso') {
      step('Files native login is refused; issuer and app sign out independently');
      const password=await writer.evaluate(async()=> (await fetch('/accounts/login/',{method:'POST'})).status);
      assert.equal(password,403);
      const account='https://auth.p0.home.arpa/realms/p0v3/account/';
      await writer.goto(files+'/accounts/logout/');
      assert((await ownerContext.cookies(account)).some(c=>c.name==='KEYCLOAK_SESSION'));
      const warm=await session(browser,'owner',accounts.owner,files,false,ownerContext);
      assert.equal(warm.oidc.passwordPosts,0);
      await warm.page.goto(libraryUrl);assert.equal(await download(warm.page,filename),hash(payload));
      const issuerUI=require('../keycloak/web.cjs');
      if(process.env.PW_SHARED_ISSUER_LOGOUT==='1')await issuerUI.clientLogout(ownerContext,'seafile-web');
      else{const issuerPage=await ownerContext.newPage();await issuerPage.goto(account);await issuerUI.logout(issuerPage);}
      await warm.page.goto(libraryUrl);assert.equal(await download(warm.page,filename),hash(payload));
      await warm.page.goto(files+'/accounts/logout/');await warm.page.goto(files+'/oauth/login/');
      await warm.page.locator('#password').waitFor();assert.equal(new URL(warm.page.url()).origin,'https://auth.p0.home.arpa');
      controls={password,warmCallback:warm.oidc.callback,warmPasswordPosts:0,separateLogout:true};
    }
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

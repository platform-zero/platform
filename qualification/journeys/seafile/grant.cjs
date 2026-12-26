'use strict';
// The writer always acts through Seahub. Both browser and phone fixtures must
// observe the committed grant before asking a different client to use it.
const assert=require('node:assert/strict');
const {openLibraryShare,removeLibraryShare,fileAddress,files}=require('./browser.cjs');
const {rootShares,soleReadOnlyShare,soleEditorShare}=require('./share-readback.cjs');
const text=(page,name)=>page.getByText(name,{exact:true});

function recipientLabel(email){
  const nick=email.split('@')[0];assert.match(nick,/^[a-z0-9-]+$/);
  return new RegExp(`(?:^|[^a-z0-9._+-])${nick}(?=$|[^a-z0-9._+-])`,'i');
}

async function persistedShares(writer,library,matches){
  await writer.goto(files+'/my-libs/');
  const [response]=await Promise.all([
    writer.waitForResponse(r=>r.request().method()==='GET'&&matches(r)),openLibraryShare(writer,library),
  ]);
  assert.equal(response.status(),200);
  return response.json();
}

const revokeReader=(...args)=>withdraw(soleReadOnlyShare,...args);
const revokeEditor=(...args)=>withdraw(soleEditorShare,...args);
async function withdraw(check,writer,library,libraryUrl,grant,mark=()=>{}){
  // A disappearing row alone does not prove the server committed withdrawal.
  const matches=rootShares(files,libraryUrl);
  mark('withdraw-before');
  const before=await persistedShares(writer,library,matches);
  const nickname=check(before,fileAddress('reader'));
  // The GET can complete before Seahub renders its replacement document.
  // Wait for this exact row, not a generic Delete icon from another panel.
  mark('withdraw-row');
  await text(grant,nickname).waitFor();
  await text(grant,check===soleReadOnlyShare?'Read-Only':'Read-Write').waitFor();
  const recipient=before[0].user_info.name;
  mark('withdraw-submit');
  const [withdrawn]=await Promise.all([
    writer.waitForResponse(r=>r.request().method()==='DELETE'&&matches(r,recipient)),removeLibraryShare(grant),
  ]);
  mark('withdraw-receipt');
  assert(withdrawn.ok(),'native withdrawal refused');
  assert.equal(await withdrawn.finished(),null);
  mark('withdraw-readback');
  assert.deepEqual(await persistedShares(writer,library,matches),[],'native grant still present');
}

const grantReader=(...args)=>share(soleReadOnlyShare,'Read-Only',...args);
const grantEditor=(...args)=>share(soleEditorShare,'Read-Write',...args);
async function share(check,permission,writer,library,libraryUrl,step){
  await writer.goto(files+'/my-libs/');
  step('Open the library share panel');
  await openLibraryShare(writer,library);
  const panel=writer.locator('#share-to-user-panel');
  await text(panel,'Search users...').click();
  const email=fileAddress('reader'),label=recipientLabel(email);
  await writer.getByPlaceholder('Search users',{exact:true}).fill(email);
  step('Select the exact admitted recipient');
  await writer.getByRole('option').filter({hasText:label}).click();
  step(`Choose native ${permission} permission`);
  await panel.locator('.permission-editor__control').click();
  await writer.locator('.permission-editor__option').filter({hasText:new RegExp('^'+permission)}).click();
  step('Submit the native share');
  const submit=panel.getByRole('button',{name:'Submit',exact:true});
  const matches=rootShares(files,libraryUrl);
  const [saved]=await Promise.all([
    writer.waitForResponse(r=>r.request().method()==='PUT'&&matches(r)),submit.click(),
  ]);
  assert(saved.ok(),'native grant submission refused');
  const created=await saved.json();
  assert.deepEqual(created.failed,[],'native grant submission returned a refusal');
  check(created.success,email);
  step('Read the native grant row');
  // A row rendered after submit can be optimistic. Reopen in a new document.
  const nickname=check(await persistedShares(writer,library,matches),email);
  const rows=panel.locator('.share-list-container tr');
  const grant=rows.filter({has:text(writer,nickname)});
  await text(grant,permission).waitFor();
  return grant;
}
module.exports={grantReader,revokeReader,grantEditor,revokeEditor,recipientLabel};

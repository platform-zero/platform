'use strict';
// Compose one unsent draft for the qualification journey.
const assert=require('node:assert/strict');
const {randomBytes,createHash}=require('node:crypto');
const {origin,login,compose}=require('./mail-ui.cjs');
const {fixture,mailbox}=require('../../journey_core/fixtures.cjs');
const {mailboxRoot}=require('./draft-export.cjs');

async function saveDraft(browser,mark,tag=randomBytes(6).toString('hex')){
  assert.match(tag,/^[a-f0-9]{12}$/);const bytes=randomBytes(149);
  const subject='Field note '+tag,body='Unsent private note '+tag;
  const filename='field-'+tag+'.bin',recipient=mailbox(fixture('sogo','drafts').outsider);
  const sha256=createHash('sha256').update(bytes).digest('hex');
  mark('writer login');const page=await login(browser,'owner');
  mark('compose and attach');const upload=await compose(page,recipient,subject,body,filename,bytes);
  mark('save');
  const [save]=await Promise.all([page.waitForResponse(r=>{
    const u=new URL(r.url());
    return u.origin===origin&&u.pathname.startsWith(mailboxRoot+'Mail/0/')&&u.pathname.endsWith('/save')&&
      r.request().method()==='POST'&&!/^multipart\//i.test(r.request().headers()['content-type']);
  }),page.locator('[ng-click="editor.save()"]').click()]);
  assert(save.ok());const {uid}=await save.json();
  assert(typeof uid==='string'||Number.isInteger(uid));
  assert(/^[1-9][0-9]{0,9}$/.test(String(uid))&&Number(uid)<2**32);
  return {page,uid:String(uid),subject,body,recipient,filename,sha256,upload,saveURL:save.url()};
}
module.exports={saveDraft};

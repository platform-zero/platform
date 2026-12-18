'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const {createHash,randomBytes}=require('node:crypto');
const {launch}=require('../../journey_core/browser.cjs');
const {origin,login,compose,download}=require('../sogo/mail-ui.cjs');
const {mailActors,mailbox}=require('../../journey_core/fixtures.cjs');
let stage='launch';

async function openMessage(p,user,folder,subject) {
  const row=p.locator('md-list-item.sg-message-list-item').filter({hasText:subject});
  const until=Date.now()+45000;
  do {
    await p.getByText(folder,{exact:true}).first().click();
    if(await row.isVisible())break;
    try{await row.waitFor({timeout:2500});break;}catch(e){if(e.name!=='TimeoutError')throw e;}
    await p.reload();
  } while(Date.now()<until);
  const prefix=`/SOGo/so/${user}/Mail/0/folder${folder==='Inbox'?'INBOX':folder}/`;
  const view=p.waitForResponse(r=>{const u=new URL(r.url());return u.origin===origin && u.pathname.startsWith(prefix) && /^\d+\/view$/.test(u.pathname.slice(prefix.length));});
  await row.click();const opened=await view;assert(opened.ok());
  await p.getByRole('heading',{name:subject,exact:true}).waitFor();return opened.url();
}

async function submit(b,tag,bytes){
  assert.match(tag,/^[a-f0-9]{16}$/);assert(Buffer.isBuffer(bytes)&&bytes.length===2053);
  const subject='Local delivery '+tag,body='Meet at the fountain. '+tag;
  const file='route-'+tag+'.bin',sha=createHash('sha256').update(bytes).digest('hex');
  const smtp=fs.readFileSync(path.join(process.env.PW_SITE,'envelope-result'),'utf8').trim();assert.match(smtp,/^local=250 relay=5\d\d$/);
  const shared=process.env.PW_SOGO_DELIVERY==='shared', {owner:sender,reader:recipient}=mailActors();
  stage='sender composes';const alice=await login(b,'owner');await compose(alice,mailbox(recipient),subject,body,file,bytes);
  stage='Alice sends';const [reply]=await Promise.all([alice.waitForResponse(r=>{
    const u=new URL(r.url());return u.origin===origin&&r.request().method()==='POST'&&u.pathname.endsWith('/send');
  }),alice.locator('[ng-click="editor.send()"]').click()]);
  const ack=await reply.json().catch(()=>({}));assert(reply.ok() && ack.status==='success',`send returned HTTP ${reply.status()}`);
  stage='Alice reopens Sent';await alice.context().close();
  return {subject,body,file,bytes,sha,smtp,shared,sender,recipient};
}

async function run(){
  const b=await launch(origin);
  try{
    const {subject,body,file,bytes,sha,smtp,shared,sender,recipient}=await submit(b,randomBytes(8).toString('hex'),randomBytes(2053));
    const sent=await login(b,'owner');await openMessage(sent,sender,'Sent',subject);
    const original=await download(sent,'Download message');
    stage='Bob opens Inbox';const bob=await login(b,'reader');const known=await openMessage(bob,recipient,'Inbox',subject);
    await require('../../journey_core/review.cjs')(bob,origin);
    stage='Bob downloads received mail and attachment';const delivered=await download(bob,'Download message');
    const archive=await download(bob,'Download all attachments');
    const messageId=execFileSync('python3',['-B',path.join(__dirname,'check_delivery.py'),...(shared?['--disjoint']:[]),original,delivered,subject,body,file,sha,archive],{encoding:'utf8'}).trim();
    stage='outsider opens own mailbox';const other=await login(b,'outsider');
    stage='known recipient message denied';const denied=await other.evaluate(async url=>(await fetch(url,{redirect:'error',cache:'no-store'})).status,known);assert.equal(denied,403);
    const sso=shared||process.env.PW_SOGO_DELIVERY==='sso';
    if(sso){
      stage='unbound issuer denied'; await login(b,'nonmember');
      stage='native password entry denied';
      const passwordDenied=await other.evaluate(async origin=>(await fetch(origin+'/SOGo/connect',{method:'POST',redirect:'manual'})).status,origin);
      assert.equal(passwordDenied,403);
    }
    console.log(JSON.stringify({journey:'local-mail-delivery',mode:sso?'sso':'native',messageId,attachmentBytes:bytes.length,sha256:sha,excluded:denied,smtp}));
  }finally{await b.close();}
}
module.exports={openMessage};
if(require.main===module)run().catch(e=>{console.error('Local mail failed:',stage,e.name,String(e.stack).match(/(?:web|mail-ui|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

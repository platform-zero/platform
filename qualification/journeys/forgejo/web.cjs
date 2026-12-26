'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const {launch,origin}=require('../../journey_core/browser.cjs');
const failureExit=require('../../full_stack/failure-step.cjs');
const {readComment,runTag}=require('./readback.cjs');
const app=origin('forgejo');

function native(mark){
  const names={owner:'fjowner',collaborator:'fjcollab',nonmember:'fjvisitor'};
  const used=new Set();
  async function login(browser,role){
    assert(Object.hasOwn(names,role)&&!used.has(role));
    used.add(role);
    const file=join(process.env.PW_SITE,role+'-initial');
    const match=/^login=([a-z]+)\ninitial-password=([ -~]{64})\n$/.exec(readFileSync(file,'utf8'));
    assert(match&&match[1]===names[role]);
    const context=await browser.newContext({serviceWorkers:'block'});
    await context.route('**/*',route=>new URL(route.request().url()).origin===app?route.continue():route.abort());
    const page=await context.newPage();
    mark(role+' sign-in');
    await page.goto(app+'/user/login');
    await page.locator('#user_name').fill(names[role]);
    await page.locator('#password').fill(match[2]);
    await page.locator('form').filter({has:page.locator('#user_name')}).locator('button[type=submit],button.primary').first().click();
    mark(role+' required password change');
    const changed=randomBytes(32).toString('base64url')+'Ab1!';
    const repeat=page.locator('#retype');
    await repeat.waitFor();
    const rotate=page.locator('form').filter({has:repeat});
    await rotate.locator('#password').fill(changed);
    await repeat.fill(changed);
    await rotate.locator('button[type=submit],button.primary').first().click();
    await repeat.waitFor({state:'detached'});
    mark(role+' identity');
    await visit(page,app+'/user/settings');
    assert.equal(await page.locator('input[name=name]').inputValue(),names[role]);
    return page;
  }
  return {names,login};
}
async function visit(page,url){
  const reply=await page.goto(url);
  assert.equal(reply.status(),200);
  assert.equal(page.url(),url);
}
async function create(page,repo,root,mark){
  mark('private repository');
  await visit(page,app+'/repo/create');
  await page.locator('[name=repo_name]').fill(repo);
  await page.locator('[name=private]').check();
  await page.getByRole('button',{name:/create repository/i}).click();
  await page.waitForURL(root);
}
async function collaborate(page,names,root,mark){
  mark('grant collaborator');
  await visit(page,root+'/settings/collaboration');
  const form=page.locator('#repo-collab-form');
  await form.locator('[name=collaborator]').fill(names.collaborator);
  await form.locator('button.primary').click();
  await page.locator('.flex-item-title').getByRole('link',{name:names.collaborator,exact:true}).waitFor();
}
async function issue(page,root,title,mark){
  mark('open issue');
  await visit(page,root+'/issues/new');
  await page.locator('#issue_title').fill(title);
  await page.locator('#new-issue button.primary').click();
  await page.waitForURL(root+'/issues/1');
}
async function respond(page,root,title,witness,mark){
  mark('collaborator finds issue');
  await visit(page,root+'/issues');
  await page.getByRole('link',{name:title,exact:true}).click();
  await page.waitForURL(witness.issue);
  mark('compose comment');
  const form=page.locator('#comment-form');
  const editor=form.locator('textarea:visible, .cm-content[contenteditable=true]:visible');
  await editor.click();
  await page.keyboard.insertText(witness.comment);
  mark('submit comment');
  const [ack]=await Promise.all([
    page.waitForResponse(r=>r.request().method()==='POST'&&r.url().split('?')[0]===witness.issue+'/comments'),
    form.getByRole('button',{name:'Comment',exact:true}).click(),
  ]);
  assert([200,201,302,303].includes(ack.status()));
  mark('collaborator reads comment');
  await readComment(page,witness);
}
async function refuse(page,url,privateText){
  const reply=await page.goto(url);
  assert.equal(reply.status(),404);assert.equal(page.url(),url);
  const body=await page.locator('body').innerText();
  for(const text of privateText)assert(!body.includes(text));
}
async function run(mark,grant=null){
  const mode=process.env.PW_FORGEJO_MODE;
  assert(['direct','historical','sso'].includes(mode));
  if(grant)assert.equal(mode,'sso');
  const access=mode==='sso'?require('./sso.cjs').suite(grant):native(mark);
  const id=runTag(Boolean(grant)),repo='handover-'+id;
  const browser=await launch(app);
  try{
    const people={};
    for(const role of ['owner','collaborator','nonmember']){
      mark(role+' login');
      people[role]=await access.login(browser,role);
    }
    const {owner,collaborator,nonmember}=people;
    assert.equal(new Set(Object.values(people).map(p=>p.context())).size,3);
    const root=`${app}/${access.names.owner}/${repo}`,title='Research '+id;
    const witness={issue:root+'/issues/1',author:access.names.collaborator,comment:`Reviewed the handover ${id}.`};
    const step=require('../../journey_core/progress.cjs').journey('forgejo.collaborate');
    await step('repository',()=>create(owner,repo,root,mark));
    await step('grant',()=>collaborate(owner,access.names,root,mark));
    await step('issue',()=>issue(owner,root,title,mark));
    await step('respond',()=>respond(collaborator,root,title,witness,mark));
    mark('owner reads attributed comment');
    await visit(owner,witness.issue);
    await step('read-comment',()=>readComment(owner,witness));
    await require('../../journey_core/review.cjs')(owner,app);
    mark('excluded user');
    await step('repo-denied',()=>refuse(nonmember,root,[title,witness.comment]));
    await step('issue-denied',()=>refuse(nonmember,witness.issue,[title,witness.comment]));step.finish();
    if(access.finish)await access.finish(browser,collaborator,witness.issue,witness.comment,mark);
  }finally{await browser.close();}
}
module.exports={run};
if(require.main===module){
  let stage='launch';
  run(s=>{stage=s;}).catch(()=>{process.exitCode=failureExit('forgejo',stage);});
}

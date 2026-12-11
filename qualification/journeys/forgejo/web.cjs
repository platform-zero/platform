'use strict';
const assert = require('node:assert/strict');
const {randomBytes} = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {launch} = require('../seafile/browser.cjs');
const origin = 'https://forgejo.p0.home.arpa';
const nativeAccounts = {owner:'fjowner', collaborator:'fjcollab', nonmember:'fjvisitor'};
let stage = 'launch';

async function login(browser,role) {
  stage = `${role} sign-in`;
  const ctx = await browser.newContext({serviceWorkers:'block'});
  const page = await ctx.newPage(); page.setDefaultTimeout(12000);
  await page.goto(origin+'/user/login');
  const match = /^login=([^\n]+)\ninitial-password=([^\r\n]{64})\n$/.exec(fs.readFileSync(path.join(process.env.PW_SITE,role+'-initial'),'utf8'));
  if (!match || match[1]!==nativeAccounts[role]) throw Error('invalid original handoff');
  await page.locator('#user_name').fill(match[1]); await page.locator('#password').fill(match[2]);
  await page.locator('form').filter({has:page.locator('#user_name')}).getByRole('button',{name:/sign in/i}).click();
  stage=`${role} required password change`;
  const password = randomBytes(24).toString('hex')+'Aa!';
  await page.locator('#retype').waitFor(); await page.locator('#password').fill(password); await page.locator('#retype').fill(password);
  await page.locator('form').filter({has:page.locator('#retype')}).locator('button.primary').click();
  stage=`${role} identity`;
  await page.goto(origin+'/user/settings');
  assert.equal(await page.locator('input[name=name]').inputValue(),match[1]);
  return page;
}
async function run() {
  const run=randomBytes(6).toString('hex'), repo='handover-'+run, title='Review '+run, comment='Reviewed the handover '+run+'.';
  const sso=process.env.PW_FORGEJO_MODE==='sso'?require('./sso.cjs').suite():null;
  const accounts=sso?sso.names:nativeAccounts,signIn=sso?sso.login:login;
  const root=`${origin}/${accounts.owner}/${repo}`; const browser=await launch(origin);
  try {
    stage='owner login'; const owner=await signIn(browser,'owner');
    stage='collaborator login'; const peer=await signIn(browser,'collaborator');
    stage='nonmember login'; const outsider=await signIn(browser,'nonmember');
    stage='private repository'; await owner.goto(origin+'/repo/create');
    await owner.locator('[name=repo_name]').fill(repo);
    const privacy=owner.locator('[name=private]'); if (!await privacy.isChecked()) await privacy.check();
    await owner.getByRole('button',{name:/create repository/i}).click();
    await owner.waitForURL(root); assert.equal(new URL(owner.url()).origin,origin);
    stage='grant collaborator'; await owner.goto(root+'/settings/collaboration');
    await owner.locator('#repo-collab-form [name=collaborator]').fill(accounts.collaborator);
    await owner.locator('#repo-collab-form button.primary').click();
    await owner.locator('.flex-item-title').getByRole('link',{name:accounts.collaborator,exact:true}).waitFor();
    stage='open issue'; await owner.goto(root+'/issues/new'); await owner.locator('#issue_title').fill(title);
    await owner.locator('#new-issue button.primary').click(); await owner.waitForURL(root+'/issues/1');
    const issue=owner.url();
    stage='collaborator finds issue'; await peer.goto(root+'/issues'); await peer.getByRole('link',{name:title,exact:true}).click();
    assert.equal(peer.url(),issue);
    stage='compose comment'; await peer.locator('#comment-form textarea:visible').fill(comment);
    stage='submit comment'; await peer.locator('#comment-form button.primary').click();
    stage='collaborator reads comment';
    await peer.locator('.comment-body .render-content').getByText(comment,{exact:true}).waitFor();
    stage='owner reads attributed comment'; await owner.reload();
    const row=owner.locator('.timeline-item.comment').filter({has:owner.locator('.comment-body .render-content').getByText(comment,{exact:true})});
    await row.waitFor(); assert.equal(await row.count(),1);
    await row.getByRole('link',{name:accounts.collaborator,exact:true}).first().waitFor();
    stage='excluded user'; const denied=[];
    for(const url of [root,issue]) {
      const response=await outsider.goto(url); assert.equal(outsider.url(),url); assert([403,404].includes(response.status()));
      assert.equal(await outsider.getByText(title,{exact:true}).count(),0); assert.equal(await outsider.getByText(comment,{exact:true}).count(),0); denied.push(response.status());
    }
    stage='returning member, admission and sign-outs'; const controls=sso?await sso.finish(browser,peer,issue,comment):{};
    console.log(JSON.stringify({journey:'forgejo-private-issue',mode:process.env.PW_FORGEJO_MODE,...controls,repo,issue:1,commentAuthor:accounts.collaborator,comment,excluded:denied}));
  } finally { await browser.close(); }
}
run().catch(e=>{console.error('Forgejo failed:',stage,e.name,String(e.stack).match(/(?:web|sso|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

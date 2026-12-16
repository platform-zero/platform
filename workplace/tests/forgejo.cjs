'use strict';
// Disposable SSO fixture only. Browser handles personal authorisation and independent readback;
// the CLI receives one scoped personal token, never a browser session or password.
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,origin}=require('../../qualification/journey_core/browser.cjs');
const {suite}=require('../../qualification/journeys/forgejo/sso.cjs');
const {readComment}=require('../../qualification/journeys/forgejo/readback.cjs');
const native=require('./native.cjs')('forgejo');
const witness=require('./native.cjs')('forgejo',{witness:true});
const app=origin('forgejo'), settings=app+'/user/settings/applications';
let stage='admission';
function mark(s){stage=s;console.log('Forgejo native:',s);}
async function oneTime(p){
  await p.waitForURL(settings);
  const line=await p.locator('.ui.info.message').first().innerText();
  const token=line.trim();
  if(!/^[a-zA-Z0-9_-]{32,128}$/.test(token))throw Error('missing one-time result');
  await p.goto(settings);
  assert.equal(await p.getByText(token,{exact:true}).count(),0);
  return token;
}
async function issue(p,label,scope,resource='issue'){
  mark('open personal access settings');
  const r=await p.goto(settings+'/tokens/new');assert.equal(r.status(),200);
  const form=p.locator('#scoped-access-form');await form.locator('#name').fill(label);
  // These users have only the synthetic test repo, or no repos at all. No admin or user scope.
  const all=form.locator('#resource-all');
  if(!await all.isChecked())await form.locator('label[for="resource-all"]').click();
  assert(await all.isChecked());
  mark('choose '+resource+' scope');
  const select=form.locator('#access-token-scope-'+resource);
  await select.selectOption(scope+':'+resource);
  assert.deepEqual(await form.locator('select[name=scope]').evaluateAll(nodes=>nodes.map(n=>n.value).filter(Boolean)),[scope+':'+resource]);
  mark('create disposable token once');await form.locator('#scoped-access-submit').click();
  return oneTime(p);
}
async function change(p,label,action){
  const row=p.locator('.flex-item').filter({has:p.getByText(label,{exact:true})});
  await row.locator(`button[data-modal-id="${action}-token"]`).click();
  const dialog=p.locator(`#${action}-token`);await dialog.waitFor();
  const [ack]=await Promise.all([p.waitForResponse(r=>r.url()===settings+'/tokens/'+action&&r.request().method()==='POST'),
    dialog.locator('.positive,.approve,.ok').first().click()]);
  assert(ack.ok());
  if(action==='regenerate')return oneTime(p);
  await row.waitFor({state:'detached'});
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(app,'https://forgejo.p0.home.arpa');
  const b=await launch(app),s=suite(),id=randomBytes(6).toString('hex');
  const repo='handover-'+id,root=`${app}/${s.names.owner}/${repo}`,title='Research '+id,comment='Review complete '+id;
  const resource=[s.names.owner,repo,'1'];
  try{
    mark('three SSO principals');
    const owner=await s.login(b,'owner'),peer=await s.login(b,'collaborator'),outsider=await s.login(b,'nonmember');
    mark('private project');await owner.goto(app+'/repo/create');
    await owner.locator('[name=repo_name]').fill(repo);
    const privacy=owner.locator('[name=private]');if(!await privacy.isChecked())await privacy.check();
    const initial=owner.locator('input[name=auto_init]');
    // Forgejo 17 wraps this checkbox in a label, as it does the private toggle.
    await initial.check();
    assert(await initial.isChecked());
    await owner.getByRole('button',{name:/create repository/i}).click();await owner.waitForURL(root);
    mark('initial commit witness');
    const commit=owner.locator('a[href*="/commit/"]').first();await commit.waitFor();
    const link=new URL(await commit.getAttribute('href'),root);
    assert.equal(link.origin,app);assert(link.href.startsWith(root+'/commit/'));
    const oid=link.pathname.split('/').at(-1);assert.match(oid,/^[a-f0-9]{40}$/);
    await owner.goto(root+'/settings/collaboration');
    await owner.locator('#repo-collab-form [name=collaborator]').fill(s.names.collaborator);
    await owner.locator('#repo-collab-form button.primary').click();
    await owner.locator('.flex-item-title').getByRole('link',{name:s.names.collaborator,exact:true}).waitFor();
    mark('human assignment');await owner.goto(root+'/issues/new');await owner.locator('#issue_title').fill(title);
    await owner.locator('#new-issue button.primary').click();await owner.waitForURL(root+'/issues/1');
    const issueUrl=owner.url();
    const token=await issue(peer,id,'write'),other=await issue(outsider,id,'read');
    mark('authorized issue and denied outsider');
    assert.equal((await native(token,'issue',...resource)).result?.title,title);
    assert.equal((await witness(other,'issue',...resource)).status,404);
    mark('post one comment');
    const reply=await native(token,'comment',...resource,comment);
    assert.equal(reply.result?.user.login,s.names.collaborator);
    mark('owner verifies author');await owner.reload();
    await readComment(owner,{issue:issueUrl,comment,author:s.names.collaborator});
    await require('../../qualification/journey_core/review.cjs')(owner,app);
    mark('rotate and verify prior token refusal');
    const next=await change(peer,id,'regenerate');assert(token!==next);
    assert.equal((await native(token,'issue',...resource)).status,401);
    const comments=await native(next,'comments',...resource);
    assert.equal(comments.result.filter(x=>x.body===comment&&x.user.login===s.names.collaborator).length,1);
    mark('revoke');await change(peer,id,'delete');
    assert.equal((await native(next,'issue',...resource)).status,401);
    await change(outsider,id,'delete');
    const gitKey=await issue(peer,'git-'+id,'read','repository');
    const gitRead=()=>native({username:s.names.collaborator,token:gitKey},'head',s.names.owner,repo);
    const metadata=()=>native(gitKey,'repository',s.names.owner,repo);
    mark('private repository grant');assert.equal((await metadata()).result?.private,true);
    mark('stock Git matches browser commit');assert.equal((await gitRead()).result?.head,oid);
    await change(peer,'git-'+id,'delete');mark('revoked Git read refused');
    assert.equal((await metadata()).status,401);
    assert.equal((await gitRead()).error,'request-failed');
    mark('returning SSO witness');await s.finish(b,peer,issueUrl,comment);
    console.log(JSON.stringify({journey:'forgejo.native-comment',gitHead:true,attributed:true,renewed:true,revoked:401,outsider:404}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('Forgejo native failed:',stage,e.name,String(e.stack).match(/forgejo\.cjs:\d+/)?.[0]);process.exitCode=1;});

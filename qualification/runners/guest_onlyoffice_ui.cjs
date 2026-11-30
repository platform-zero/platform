'use strict';
// Stock Seahub library UI and the desktop CE editor, only inside a fresh
// identity-bound Files page supplied by the v2 transport. No request client.
const {need} = require('./guest_multi_origin.cjs');
const C = require('./guest_seafile_contract.cjs');
const {account} = require('./guest_seafile_ui.cjs');
const {FILES,FILE,LIB,item,editorURL} = require('./guest_onlyoffice_contract.cjs');
const exact = {exact:true};
const link = (p,name)=>p.getByRole('link',{name,exact:true});
const button = (p,name)=>p.getByRole('button',{name,exact:true});
const matches = (r,p,u,m)=>r.url() === u && r.request().method() === m && r.frame() === p.mainFrame() && !r.request().redirectedFrom();
async function open(p,url) {
  const r=await p.goto(url,{waitUntil:'domcontentloaded'});
  need(r && matches(r,p,url,'GET') && r.status()===200 && p.url()===url);
}
async function observe(p,url,method,click) {
  const [r]=await Promise.all([p.waitForResponse(r=>matches(r,p,url,method)),click()]);
  need(r.status()===200); return r;
}
const libURL = repo => {need(C.uuid(repo));return FILES+'/library/'+repo+'/'+encodeURIComponent(LIB)+'/';};
async function create(p,actor,spend) {
  const list=await observe(p,FILES+'/api/v2.1/repos/?type=mine','GET',()=>open(p,C.MINE));
  need((await list.json()).repos.every(v=>v.repo_name!==LIB));
  await button(p.locator('.cur-view-path h3').filter({hasText:'My Libraries'}),'Operations').click();
  await p.getByText('New Library',exact).click(); const d=p.getByRole('dialog');
  await d.locator('#repoName').fill(LIB); await spend('create');
  const r=await observe(p,FILES+'/api2/repos/?from=web','POST',()=>button(d,'Submit').click());
  const row=await r.json();need(C.uuid(row.repo_id) && row.repo_name===LIB && row.email===actor.email && row.permission==='rw');
  return row.repo_id;
}
async function libraryLink(p,repo,shared) {
  await open(p,shared?C.SHARED:C.MINE);
  const a=link(p,LIB); await a.waitFor(); need(new URL(await a.getAttribute('href'),p.url()).href===libURL(repo));return a;
}
async function shelf(p,repo,shared,empty=false) {
  const a=await libraryLink(p,repo,shared);
  const [res]=await Promise.all([p.waitForResponse(r=>{
    const u=new URL(r.url());return matches(r,p,u.href,'GET') && u.origin===FILES && u.pathname==='/api/v2.1/repos/'+repo+'/dir/' &&
      u.searchParams.get('p')==='/' && !u.searchParams.has('t');
  }),a.click()]); await p.waitForURL(libURL(repo));need(res.status()===200);
  const {dirent_list:rows,user_perm}=await res.json();need(user_perm==='rw' && Array.isArray(rows) && rows.length===(empty?0:1));
  if (!empty) {
    need(rows[0].type==='file' && rows[0].name===FILE);const file=link(p,FILE);await file.waitFor();
    need(new URL(await file.getAttribute('href'),p.url()).href===item(repo));return file;
  }
}
async function upload(p,repo,bytes,spend,gate) {
  await shelf(p,repo,false,true);
  await p.locator('.dir-operation [aria-label="More operations"]').click();
  const [chooser]=await Promise.all([p.waitForEvent('filechooser'),p.getByText('Upload Files',exact).click()]);
  gate.seed(bytes);await spend('upload');
  const [reply,target]=await Promise.all([
    p.waitForResponse(r=>matches(r,p,r.url(),'POST') && r.url().startsWith(FILES+'/seafhttp/upload-aj/')),
    p.waitForResponse(r=>matches(r,p,C.uploadLink(repo),'GET')).then(async r=>{
      need(r.status()===200);const target=await r.json();gate.uploadTarget(target);return target;
    }),
    chooser.setFiles({name:FILE,mimeType:'application/vnd.openxmlformats-officedocument.wordprocessingml.document',buffer:bytes})]);
  need(reply.url()===target+'?ret-json=1' && reply.status()===200);await shelf(p,repo,false);
}
async function aclPanel(p,repo,editor,granted) {
  const a=await libraryLink(p,repo,false),row=p.locator('tr').filter({has:a});await row.hover();await row.getByTitle('Share',exact).click();
  const d=p.locator('.share-dialog');await d.locator('.op-target').filter({hasText:/^Office revision exercise$/}).waitFor();
  const r=await observe(p,C.grant(repo)+'&share_type=user','GET',()=>d.getByText('Share to user',exact).click());
  const rows=await r.json(), panel=d.locator('#share-to-user-panel');need(Array.isArray(rows) && rows.length===(granted?1:0));
  if (granted) {
    const acl=rows[0];need(acl.share_type==='user' && acl.permission==='rw' && acl.is_admin===false && acl.user_info.name===editor.email);
    const only=panel.locator('.share-list-container tbody tr');need(await only.count()===1);
    await only.getByText(acl.user_info.nickname,exact).waitFor();await only.getByText('Read-Write',exact).waitFor();
  } else await panel.getByText('No items',exact).waitFor();
  return panel;
}
async function changeShare(p,repo,editor,grant,spend) {
  // A share applies to the library root. Never share a library with other items.
  await shelf(p,repo,false); const panel=await aclPanel(p,repo,editor,!grant);
  if (grant) {
    await panel.locator('#user-select').click();const pop=p.locator('.user-select-popover');
    const r=await observe(p,FILES+'/api2/search-user/?q='+encodeURIComponent(editor.email),'GET',
      ()=>pop.getByPlaceholder('Search users',exact).fill(editor.email));
    const {users}=await r.json();need(users.length===1 && users[0].email===editor.email);
    await pop.getByRole('option').getByText(users[0].name,exact).click();await p.keyboard.press('Escape');
    await panel.locator('.permission-editor__control').click();await p.locator('.permission-editor__option').filter({hasText:/^Read-Write/}).click();
    await spend('grant-editor');await observe(p,C.grant(repo),'PUT',()=>button(panel,'Submit').click());
  } else {
    const remove=panel.locator('.share-list-container tbody tr').getByTitle('Unshare',exact);
    await remove.waitFor();await spend('revoke-editor');
    const [r]=await Promise.all([p.waitForResponse(r=>{const u=new URL(r.url());return matches(r,p,r.url(),'DELETE') && u.origin===FILES &&
      u.pathname===new URL(C.grant(repo)).pathname && u.searchParams.get('p')==='/';}),remove.click()]);need(r.ok());
  }
  await aclPanel(p,repo,editor,grant); // Fresh stock dialog + server rows; click alone isn't a grant/revocation.
}
async function editor(p,repo,shared,boundary) {
  const file=await shelf(p,repo,shared),url=item(repo);
  const r=await observe(p,url,'GET',()=>file.click());need(r.request().isNavigationRequest());
  await p.waitForURL(url,{waitUntil:'domcontentloaded'});need(p.url()===url);
  const f=p.frameLocator('iframe[src*="/web-apps/apps/documenteditor/"]');await f.locator('#id_viewer').waitFor();
  const fs=p.frames().filter(f=>f.parentFrame()===p.mainFrame() && editorURL(f.url()));need(fs.length===1);
  await fs[0].locator('.asc-loadmask').waitFor({state:'hidden'}); boundary.ready();return fs[0];
}
async function edit(p,repo,shared,marker,spend,boundary) {
  await spend(shared?'editor-edit':'author-edit'); // Opening the editor can itself start a callback-bearing session.
  const f=await editor(p,repo,shared,boundary);await f.getByText('Home',exact).waitFor();
  await f.locator('#id_viewer_overlay').click({position:{x:500,y:200}});
  await p.keyboard.press('Control+End');await p.keyboard.press('Enter');await p.keyboard.type(marker,{delay:40});
  await p.keyboard.press('Control+s');await open(p,C.MINE);boundary.close(); // Normal close; only poll saved bytes after this.
}
async function findSaved(p,repo,markers,boundary) {
  const f=await editor(p,repo,false,boundary);
  // Search dialog only, never type into the document on recovery. Require
  // a positive visible result count for each distinct marker, not its echoed input.
  for (const marker of markers) {
    await f.locator('#id_viewer_overlay').click({position:{x:500,y:200}});await p.keyboard.press('Control+f');
    const search=f.getByRole('textbox',{name:/^Search$/i});await search.waitFor();
    await search.fill('Not in this document: '+marker);await search.press('Enter');
    await f.getByText(/^(?:0 (?:of|\/) 0|No results found)$/i).waitFor();
    await search.fill(marker);await search.press('Enter');
    await f.getByText(/^1 (?:of|\/) 1$/i).waitFor();await search.press('Escape');
  }
  await open(p,C.MINE);boundary.close();
}
async function denied(p,repo,actor,markers) {
  await open(p,item(repo));await p.locator('img[src$="/img/error-tip.png"] + p').filter({hasText:/^Unable to view file$/}).waitFor();
  const html=await p.content();need(!await p.locator('iframe, .file-view-content, #login-form, #kc-form-login').count() &&
    !(await p.locator('body').innerText()).includes(FILE) && markers.every(m=>!html.includes(m)));await account(p,actor);
}
module.exports={create,upload,changeShare,aclPanel,edit,findSaved,denied};

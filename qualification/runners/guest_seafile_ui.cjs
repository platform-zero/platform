'use strict';
// Human UI actions and passive, same-page response observations for Seahub CE
// 13.0.28. No admin/API client, token minting, share links or screenshots.
const {need, nativeSubmit} = require('./guest_multi_origin.cjs');
const {authorization, authn} = require('./guest_searxng.cjs');
const C = require('./guest_seafile_contract.cjs');
const {FILES, LOGIN, MINE, SHARED, LIB, FILE, item, library, grant} = C;
const exact = {exact:true};
const button = (p, name) => p.getByRole('button', {name, exact:true});
const link = (p, name) => p.getByRole('link', {name, exact:true});
const req = (r, page, url, method) => r.url() === url && r.request().method() === method &&
  r.frame() === page.mainFrame() && !r.request().redirectedFrom();
async function okDocument(page, url) {
  const r = await page.goto(url, {waitUntil:'domcontentloaded'});
  need(r && req(r,page,url,'GET') && r.status() === 200 && page.url() === url);
}
async function loginScreen(page, entry) {
  const r = await page.goto(entry, {waitUntil:'domcontentloaded'});
  need(r?.status() === 200 && authorization(new URL(page.url()), 'p0v3-edge', C.CALLBACK, entry));
  // Canonical files uses server-side /oauth2/start. A script navigation or
  // a public /oauth2/start?rd=... interstitial is not this selected route.
  const first = r.request().redirectedFrom(), redirect = await first?.response();
  need(first && first.isNavigationRequest() && first.frame() === page.mainFrame() && !first.redirectedFrom() &&
    first.method() === 'GET' && first.url() === entry && [302,303,307].includes(redirect?.status()) &&
    await redirect.headerValue('location') === r.url());
  const form = page.locator('#kc-form-login');
  await form.waitFor({state:'visible'});
  const [doc,action,method,target]=await form.evaluate(f=>[f.ownerDocument.URL,f.action,f.method,f.target]);
  need(doc===page.url() && method==='post' && ['', '_self'].includes(target) && authn(action) &&
    await form.locator('[name=username]').inputValue() === '' && await form.locator('[name=password]').inputValue() === '');
  return {doc,action};
}
// Top-level GET in the *very same browser context*, never a copied session
// cookie, host HTTP request, upstream identity header or external token. Inspect
// only the fixed X-Auth-Request fields; no cookie/header dump or response body.
async function gateway(page,gate,actor) {
  gate.checkGateway();
  const r = await page.goto(C.SESSION,{waitUntil:'commit'});
  need(r && req(r,page,C.SESSION,'GET') && r.request().isNavigationRequest() && !r.fromServiceWorker() &&
    !await r.headerValue('location'));
  const headers = {};
  for (const k of ['user','preferred-username','email','groups']) headers[k] = await r.headerValues('x-auth-request-'+k);
  gate.checked(actor,r.status(),headers);
}
async function edgeLogin(page, gate, role, actor, custody) {
  const initial=await loginScreen(page, LOGIN);
  const password = await custody(role,'enrolled-password'); need(C.hex(password));
  await nativeSubmit(page,'#kc-form-login',initial.doc,u=>u===initial.action && authn(u),{username:actor.login,password},gate.edgeForm);
  const form = page.locator('#kc-otp-login-form');
  await form.locator('input[name=otp]').waitFor({state:'visible'});
  const [doc,action] = await form.evaluate(f=>[f.ownerDocument.URL,f.action]);
  // Freeze the actual visible OTP form before custody spends the next time step.
  need(doc === page.url() && new URL(doc).origin === C.AUTH && authn(action) &&
    new URL(action).searchParams.get('tab_id')===new URL(initial.action).searchParams.get('tab_id'));
  const otp = await custody(role,'original-otp'); need(typeof otp === 'string' && /^[0-9]{6}$/.test(otp));
  await edgeReturn(page,gate,()=>nativeSubmit(page,'#kc-otp-login-form',doc,u=>u===action && authn(u),{otp},gate.edgeForm));
  return password;
}
async function edgeReturn(page,gate,finish) {
  const [entry] = await Promise.all([page.waitForResponse(r => r.url() === LOGIN && r.request().isNavigationRequest() &&
    r.frame() === page.mainFrame() && r.request().redirectedFrom() && gate.callback(new URL(r.request().redirectedFrom().url()))),
    finish()]);
  const cb = entry.request().redirectedFrom(), response = await cb.response();
  need(entry.status() === 200 && cb.method() === 'GET' && cb.frame() === page.mainFrame() &&
    [302,303,307].includes(response?.status()) && await response.headerValue('location') === LOGIN);
  await page.waitForURL(LOGIN,{waitUntil:'domcontentloaded'}); need(page.url() === LOGIN);
  return cb;
}
async function login(page, gate, role, actor, custody, at) {
  // File phase never enrolls. All identities must have a linked issuer witness.
  const password = await edgeLogin(page,gate,role,actor,custody);
  at('gateway'); await gateway(page,gate,actor); await okDocument(page,LOGIN);
  const nativePass = await custody(role,'seafile-password'); need(C.hex(nativePass) && nativePass !== password);
  const form = page.locator('#login-form');
  await form.waitFor(); need(await form.locator('input[name=next]').inputValue() === '/');
  const [authenticated] = await Promise.all([page.waitForResponse(r => req(r,page,LOGIN,'POST')),
    nativeSubmit(page,'#login-form',LOGIN,u=>u===LOGIN,{login:actor.email,password:nativePass},gate.nativeForm)]);
  need(authenticated.status() === 302);
  at('profile'); await account(page,actor,at);
}
async function account(page, actor, at=()=>{}) {
  await okDocument(page,MINE);
  const profile = page.locator('#account #my-info'); await profile.waitFor();
  const welcome = page.getByRole('dialog').filter({has:page.getByRole('heading',{name:'Welcome to Seafile',exact:true})});
  if (await welcome.isVisible()) await button(welcome,'Close').click();
  const [r] = await Promise.all([page.waitForResponse(r => req(r,page,FILES+'/api2/account/info/','GET')), profile.click()]);
  at('profile-reply'); need(r.status() === 200);
  at('profile-body'); const a = await r.json();
  at('profile-binding'); need(a.email === actor.email && [false,0].includes(a.is_staff) &&
    !a.is_inst_admin && !a.is_org_staff && typeof a.name === 'string' && a.name.length > 0);
  at('profile-render'); const popup = page.locator('#user-info-popup:visible');
  await popup.getByText(a.name,exact).waitFor(); await link(popup,'Log out').waitFor();
  need(await popup.getByText(/^(System|Organization|Institution) Admin$/).count() === 0);
  at('profile-close'); await profile.click();
}
async function create(page, owner, spend) {
  const [loaded] = await Promise.all([page.waitForResponse(r=>req(r,page,FILES+'/api/v2.1/repos/?type=mine','GET')),okDocument(page,MINE)]);
  need(loaded.status() === 200 && (await loaded.json()).repos.every(r=>r.repo_name !== LIB));
  const heading = page.locator('.cur-view-path h3').filter({hasText:'My Libraries'});
  await button(heading,'Operations').click(); await page.getByText('New Library',exact).click();
  const dialog = page.getByRole('dialog'); await dialog.locator('#repoName').fill(LIB);
  await spend('create');
  const [r] = await Promise.all([page.waitForResponse(r=>req(r,page,FILES+'/api2/repos/?from=web','POST')),
    button(dialog,'Submit').click()]);
  need(r.status() === 200);
  const {repo_id, repo_name, email, permission} = await r.json();
  need(C.uuid(repo_id) && repo_name === LIB && email === owner.email && permission === 'rw');
  return repo_id;
}
async function openLibrary(page, repo, shared, empty=false) {
  await okDocument(page,shared ? SHARED : MINE);
  const a = link(page,LIB); await a.waitFor();
  need(new URL(await a.getAttribute('href'), page.url()).href === library(repo));
  if (shared) await page.locator('tr').filter({has:a}).getByAltText('Read-Only library',exact).waitFor();
  const [listing] = await Promise.all([page.waitForResponse(r=>{
    const u = new URL(r.url());
    return u.origin === FILES && u.pathname === '/api/v2.1/repos/'+repo+'/dir/' && u.searchParams.get('p') === '/' &&
      !u.searchParams.has('t') && req(r,page,u.href,'GET');
  }), a.click()]);
  await page.waitForURL(library(repo)); need(listing.status() === 200);
  const {dirent_list:entries,user_perm:permission} = await listing.json();
  need(permission === (shared?'r':'rw') && Array.isArray(entries) && (empty ? entries.length === 0 :
    entries.length === 1 && entries[0].name === FILE && entries[0].type === 'file'));
}
async function upload(page, gate, repo, bytes, spend, at=()=>{}) {
  await openLibrary(page,repo,false,true);
  await page.locator('.dir-operation [aria-label="More operations"]').click();
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'),page.getByText('Upload Files',exact).click()]);
  need(!await link(page,FILE).count()); await spend('upload');
  // Bind the one allowed upload to the actual GET result from *this repo's*
  // file chooser. The UI checks file-uploaded-bytes before it sends its POST.
  at('ticket-reply');
  const token = page.waitForResponse(r => req(r,page,C.uploadLink(repo),'GET')).then(async r => {
    need(r.status() === 200); at('ticket-binding');
    const target = gate.uploadTarget(await r.json()); at('transfer'); return target;
  });
  const [url,r] = await Promise.all([token, page.waitForResponse(r=>r.url().startsWith(FILES+'/seafhttp/upload-aj/') &&
    r.request().method() === 'POST' && r.frame() === page.mainFrame()),
    chooser.setFiles({name:FILE,mimeType:'text/plain',buffer:Buffer.from(bytes,'ascii')})]);
  at('ack'); need(r.status() === 200 && req(r,page,url,'POST'));
  at('render'); await fileLink(page,repo);
  // Do not grant even read-only access to a container with other contents.
  at('listing'); await openLibrary(page,repo,false); await fileLink(page,repo);
}
async function fileLink(page, repo) {
  const a = link(page,FILE); await a.waitFor();
  need(new URL(await a.getAttribute('href'),page.url()).href === item(repo));
}
function acl(rows, reader) {
  return Array.isArray(rows) && rows.length === 1 && rows[0].share_type === 'user' && rows[0].permission === 'r' &&
    rows[0].is_admin === false && rows[0].user_info?.name === reader.email &&
    typeof rows[0].user_info.nickname === 'string' && rows[0].user_info.nickname.length > 0;
}
async function openUserShares(page,repo,open,dialog,at) {
  // ShareToUser reads the ACL on mount. It can be the initially selected tab;
  // start observing before opening, not after a click that might be a no-op.
  const [list] = await Promise.all([page.waitForResponse(r=>req(r,page,grant(repo)+'&share_type=user','GET')),
    (async()=>{
      at('dialog'); await open(); await dialog.locator('.op-target').filter({hasText:/^Shift handoff$/}).waitFor();
      at('tab'); const tab=dialog.getByRole('tab',{name:'Share to user',exact:true}); await tab.waitFor();
      const active=await tab.getAttribute('aria-selected'); need(active==='true' || active==='false');
      if(active==='false') await tab.getByText('Share to user',exact).click();
      await dialog.locator('#share-to-user-panel').waitFor(); at('list');
    })()]);
  need(list.status()===200 && !list.fromServiceWorker()); return list.json();
}
// UserSelect consumes Escape on keydown; the enclosing stock Modal toggles on
// Escape keyup. Close only the picker with a neutral click inside the panel.
async function finishRecipient(panel,pop,name) {
  const picker=panel.locator('#user-select'), selected=picker.locator('.user-name');
  await selected.waitFor();
  need(await selected.count()===1 && await selected.innerText()===name);
  const expanded=await picker.getAttribute('aria-expanded'); need(['true','false'].includes(expanded));
  if(expanded==='true') await panel.getByRole('columnheader',{name:'Permission',exact:true}).click();
  await pop.waitFor({state:'hidden'});
  need(await panel.isVisible() && await picker.getAttribute('aria-expanded')==='false' &&
    await selected.isVisible() && await selected.innerText()===name);
}
async function sharing(page, repo, reader, spend, at=()=>{}) {
  await okDocument(page,MINE);
  const a = link(page,LIB); await a.waitFor(); need(new URL(await a.getAttribute('href'),MINE).href === library(repo));
  const row = page.locator('tr').filter({has:a}); at('row'); await row.hover();
  const dialog = page.locator('.share-dialog');
  let rows = await openUserShares(page,repo,()=>button(row,'Share').click(),dialog,at);
  const panel = dialog.locator('#share-to-user-panel');
  if (spend) {
    at('empty'); need(Array.isArray(rows) && rows.length === 0); await panel.getByText('No items',exact).waitFor();
    at('search');
    await panel.locator('#user-select').click(); const pop = page.locator('.user-select-popover');
    const [results] = await Promise.all([page.waitForResponse(r=>req(r,page,FILES+'/api2/search-user/?q='+encodeURIComponent(reader.email),'GET')),
      pop.getByPlaceholder('Search users',exact).fill(reader.email)]);
    at('recipient'); need(results.status() === 200); const {users} = await results.json();
    need(Array.isArray(users) && users.length === 1 && users[0].email === reader.email && typeof users[0].name === 'string');
    const option = pop.getByRole('option'); await option.getByText(users[0].name,exact).click();
    await finishRecipient(panel,pop,users[0].name);
    at('permission');
    await panel.locator('.permission-editor__control').click();
    await page.locator('#wrapper .permission-editor__option:visible').filter({hasText:/^Read-Only/}).click();
    const value=panel.locator('.permission-editor__single-value:visible');
    need(await value.count()===1 && /^Read-Only(?:\n|$)/.test((await value.innerText()).trim()));
    at('submit'); await spend('share');
    const [r] = await Promise.all([page.waitForResponse(r=>req(r,page,grant(repo),'PUT')),button(panel,'Submit').click()]);
    need(r.status() === 200); const result = await r.json(); need(Array.isArray(result.failed) && !result.failed.length); rows = result.success;
  }
  at('acl'); need(acl(rows,reader));
  const grantRow = panel.locator('.share-list-container tbody tr'); await grantRow.getByText(rows[0].user_info.nickname,exact).waitFor();
  await grantRow.getByText('Read-Only',exact).waitFor(); need(await grantRow.count() === 1);
}
async function readFile(page, repo, actor, shared) {
  await openLibrary(page,repo,shared); await fileLink(page,repo); await okDocument(page,item(repo));
  const content = page.locator('.text-file-view .seafile-code-mirror-container .cm-content');
  const line = content.locator('.cm-line'); await line.waitFor({state:'visible'});
  need(await line.count() === 1);
  const text = await line.textContent(); need(/^Shift note: [a-f0-9]{64}$/.test(text) && await line.innerText() === text);
  const state = await page.evaluate(()=>{
    const {username,repoID,fileUuid,repoName,filePath,fileName,filePerm,canEditFile,canDownloadFile} = window.app.pageOptions;
    return {username,repoID,fileUuid,repoName,filePath,fileName,filePerm,canEditFile,canDownloadFile};
  });
  need(state.username === actor.email && state.repoID === repo && C.uuid(state.fileUuid) && state.repoName === LIB &&
    state.filePath === '/'+FILE && state.fileName === FILE && state.filePerm === (shared?'r':'rw') &&
    state.canEditFile === !shared && state.canDownloadFile === true &&
    await content.getAttribute('contenteditable') === (shared?'false':'true'));
  return {text, fileUuid:state.fileUuid};
}
async function outsider(page, repo, text, actor) {
  // Seahub's render_permission_error returns HTML with HTTP 200. Not a
  // generic 403/404, a redirect, an empty loading shell or a missing filename.
  await okDocument(page,item(repo));
  await page.locator('img[src$="/img/error-tip.png"] + p').filter({hasText:/^Unable to view file$/}).waitFor();
  need(!await page.locator('.file-view-content, .cm-content, #login-form, #kc-form-login').count() &&
    !(await page.content()).includes(text) && !(await page.locator('body').innerText()).includes(FILE));
  // A lost session must not masquerade as a product-level exclusion.
  await account(page,actor);
}
module.exports = {loginScreen,edgeLogin,edgeReturn,gateway,login,account,create,upload,sharing,readFile,outsider,acl,openUserShares,finishRecipient};

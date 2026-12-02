'use strict';
// Native forms/documents only. A status, API reply, hidden template or text on
// an unrelated page cannot acknowledge an issue, comment, grant or denial.
const {need} = require('./guest_multi_origin.cjs');
const C = require('./guest_forgejo_contract.cjs');
const url = p => C.origin+p;
async function document(page,path,statuses=[200]) {
  const r=await page.goto(url(path),{waitUntil:'domcontentloaded'});
  need(r && r.url()===url(path) && page.url()===r.url() && r.frame()===page.mainFrame() &&
    r.request().method()==='GET' && !r.request().redirectedFrom() && statuses.includes(r.status()));
}
async function visible(root,text) { const el=root.getByText(text,{exact:true}).filter({visible:true}); await el.first().waitFor(); }
async function formSubmit(page, form, button, doc, path, action, gate, spend, record=null) {
  need(await form.count()===1 && await button.count()===1 && await button.isVisible() &&
    await button.evaluate((b, expected)=>b.form && b.form.ownerDocument.URL===expected[0] && b.form.action===expected[1] &&
      b.form.method==='post' && ['','_self'].includes(b.form.target) && b.type==='submit' &&
      ['formaction','formmethod','formtarget'].every(k=>!b.hasAttribute(k)), [url(doc),url(path)]));
  if(action==='issue' || action==='comment') {
    need(record && await form.evaluate(f=>f.classList.contains('form-fetch-action')));
    const direct=(r,p)=>r.url()===url(p) && r.frame()===page.mainFrame() && r.request().method()==='POST' &&
      !r.fromServiceWorker() && !r.request().redirectedFrom();
    const dest='/-/fetch-redirect';
    // Read the stock JSON before Chromium delivers it to the submitting page.
    // Reading via Playwright after the delegate navigation races document teardown.
    const session=await page.context().newCDPSession(page); let target=null;
    try {
      const {frameTree}=await session.send('Page.getFrameTree');
      session.on('Fetch.requestPaused',async e=>{
        try {
          need(target===null && e.frameId===frameTree.frame.id && e.request.url===url(path) &&
            e.request.method==='POST' && ['XHR','Fetch'].includes(e.resourceType) && e.responseStatusCode===200 && !e.responseErrorReason);
          const types=e.responseHeaders.filter(h=>h.name.toLowerCase()==='content-type');
          need(types.length===1 && /^application\/json(?:\s*;|$)/i.test(types[0].value));
          const {body,base64Encoded}=await session.send('Fetch.getResponseBody',{requestId:e.requestId});
          need(body.length<=2048); const data=JSON.parse(base64Encoded?Buffer.from(body,'base64').toString('utf8'):body);
          need(data && Object.keys(data).join(',')==='redirect' && C.redirectOK(action,data.redirect,record));
          gate.acknowledge(action,data.redirect); target=data.redirect;
          await session.send('Fetch.continueResponse',{requestId:e.requestId});
        } catch (_) { await session.send('Fetch.failRequest',{requestId:e.requestId,errorReason:'BlockedByClient'}).catch(()=>{}); }
      });
      await session.send('Fetch.enable',{patterns:[{urlPattern:url(path),resourceType:'Fetch',requestStage:'Response'}]});
      await spend(action); gate.arm(action,path);
      const [redirect]=await Promise.all([page.waitForResponse(r=>direct(r,dest) && r.request().isNavigationRequest()),button.click()]);
      need(target!==null && redirect.status()===303 && await redirect.headerValue('location')===target);
      await page.waitForURL(url(target)); gate.settled(); return;
    } finally { await session.detach(); }
  }
  if(action!=='login') await spend(action); // durable EXCL + fsync before arming this POST
  gate.arm(action,path);
  const [ack]=await Promise.all([page.waitForResponse(r=>r.url()===url(path) && r.request().method()==='POST' &&
    r.request().isNavigationRequest() && !r.request().redirectedFrom() && r.frame()===page.mainFrame()),button.click()]);
  need([302,303].includes(ack.status())); gate.settled();
}
function submitButton(form) { return form.locator('button:not([type]),button[type=submit],input[type=submit]').filter({visible:true}); }
// Bind all sensitive writes to the exact native form inside one document task.
async function credentials(form,doc,fields) {
  await form.evaluate((f,{doc,fields})=>{
    if(f.ownerDocument.URL!==doc || f.action!==doc || f.method!=='post') throw Error('unexpected credential form');
    for(const [name,value] of Object.entries(fields)) {
      const elements=f.querySelectorAll('input[name="'+name+'"]'); const n=elements[0];
      if(elements.length!==1 || n.form!==f || !n.getClientRects().length || n.readOnly || n.disabled) throw Error('unexpected credential field');
      n.value=value;
    }
  },{doc:url(doc),fields});
}
async function identity(page,role) {
  await document(page,C.account); await visible(page,C.actors[role]+'@localhost.invalid');
  need(await page.locator('a[href="/admin"], a[href="/admin/"]').count()===0);
}
async function signIn(page,role,phase,custody,gate,spend) {
  await document(page,C.login);
  const form=page.locator('form:has(input[name=user_name]):has(input[name=password])');
  const initial=phase==='install';
  const password=await custody(role,initial?'initial':'original');
  need(typeof password==='string' && (initial?/^[\x20-\x7e]{64}$/:/^[a-f0-9]{64}$/).test(password));
  await credentials(form,C.login,{user_name:C.actors[role],password});
  await formSubmit(page,form,submitButton(form),C.login,C.login,'login',gate,null);
  if(initial) {
    await page.waitForURL(url(C.rotate));
    // Owner reserves this role's replacement durably BEFORE returning it once.
    const replacement=await custody(role,'replacement'); need(/^[a-f0-9]{64}$/.test(replacement) && replacement!==password);
    const change=page.locator('form:has(input[name=password]):has(input[name=retype])');
    const fields={password:replacement,retype:replacement};
    if(await change.locator('input[name=old_password]').isVisible()) fields.old_password=password;
    await credentials(change,C.rotate,fields);
    await formSubmit(page,change,submitButton(change),C.rotate,C.rotate,role+'-password',gate,spend);
  }
  // Never work around a blocked change-password, terms or enrollment page.
  await identity(page,role);
}
async function create(page,r,gate,spend) {
  const base=C.repo(r); await document(page,'/repo/create');
  const form=page.locator('form:has(input[name=repo_name])');
  const owner=form.locator('.owner.dropdown > .text:visible, .dropdown:has(input[name=uid]) > .text:visible');
  need(C.id(await form.locator('input[name=uid]').inputValue()) && await owner.count()===1 && (await owner.innerText()).trim()===r.owner);
  await form.locator('[name=repo_name]').fill(r.repository); await form.locator('[name=private]').check();
  await formSubmit(page,form,form.getByRole('button',{name:/^create repository$/i}),'/repo/create','/repo/create','repository',gate,spend);
  await page.waitForURL(url(base)); await privateRepo(page,r);
  const path=base+'/issues/new'; await document(page,path);
  const issue=page.locator('form:has(input[name=title]):has(textarea[name=content])');
  await issue.locator('[name=title]').fill(r.title); await issue.locator('[name=content]').fill(r.body);
  await formSubmit(page,issue,issue.getByRole('button',{name:/^(create issue|submit new issue)$/i}),path,path,'issue',gate,spend,r);
  const prefix=url(base+'/issues/'); await page.waitForURL(u=>u.href.startsWith(prefix) && C.id(u.href.slice(prefix.length)));
  r.issue=page.url().slice(prefix.length); need(C.id(r.issue));
}
async function privateRepo(page,r) {
  await document(page,C.repo(r)); await document(page,C.repo(r)+'/settings');
  need(await page.locator('input[name=private]').isChecked());
}
async function membership(page,r,gate,spend) {
  const path=C.repo(r)+'/settings/collaboration'; await document(page,path);
  const link=page.locator(`a[href="/${C.actors.collaborator}"]`).filter({hasText:C.actors.collaborator});
  if(spend) {
    need(await link.count()===0);
    const form=page.locator('form:has(input[name=collaborator])');
    await form.locator('[name=collaborator]').fill(C.actors.collaborator);
    await formSubmit(page,form,form.getByRole('button',{name:/^add collaborator$/i}),path,path,'collaboration',gate,spend);
    await document(page,path);
  }
  await link.waitFor({state:'visible'});
  // Check the collaboration row, not a dashboard suggestion or a permitted user merely seeing a repo.
  const mode='.access-mode > summary.options > .text:visible';
  const row=page.locator('.flex-item').filter({has:link}).filter({has:page.locator(mode)});
  need(await row.count()===1);
  const selected=row.locator(mode);
  need(await selected.count()===1); const access=(await selected.innerText()).trim().toLowerCase();
  need(['read','write'].includes(access) && await page.locator(`a[href="/${C.actors.nonmember}"]`).count()===0);
  return access;
}
async function entry(page,prefix,text,author) {
  const matches=page.locator(`[id^="${prefix}-"]`).filter({has:page.locator('.markup').getByText(text,{exact:true})});
  const ids=(await matches.evaluateAll(nodes=>nodes.map(n=>n.id))).map(s=>s.slice(prefix.length+1)).filter(C.id);
  need(ids.length===1); const block=page.locator(`#${prefix}-${ids[0]}`);
  await visible(block.locator('.markup'),text);
  const by=block.locator(`.comment-header a.author[href="/${author}"]:visible`).filter({hasText:new RegExp('^'+author+'$')});
  need(await by.count()===1); return ids[0];
}
async function read(page,r,withComment) {
  await document(page,C.repo(r)+'/issues/'+r.issue);
  const heading=page.locator('#issue-title-display h1:visible');
  // The stock template renders title text and a separate visible #index in one H1.
  need(await heading.count()===1 && (await heading.locator('span.index:visible').innerText()).trim()==='#'+r.issue &&
    (await heading.innerText()).replace(/\s+/g,' ').trim().replace(/\s*#[1-9]\d*$/,'')===r.title);
  const issueId=await entry(page,'issue',r.body,r.owner);
  const commentId=withComment?await entry(page,'issuecomment',r.comment,r.collaborator):null;
  return {issueId,commentId};
}
async function comment(page,r,gate,spend) {
  const path=C.repo(r)+'/issues/'+r.issue; const before=await read(page,r,false);
  need(before.issueId===r.issueId && await page.getByText(r.comment,{exact:true}).count()===0);
  const form=page.locator('form:has(textarea[name=content])').filter({has:page.getByRole('button',{name:/^comment$/i})});
  await form.locator('textarea[name=content]').fill(r.comment);
  await formSubmit(page,form,form.getByRole('button',{name:/^comment$/i}),path,path+'/comments','comment',gate,spend,r);
}
function hidden(body,r) { need([r.title,r.body,r.comment].every(s=>!body.includes(s))); }
async function deny(page,r) {
  for(const path of [C.repo(r),C.repo(r)+'/issues/'+r.issue]) {
    await document(page,path,[403,404]); const body=await page.locator('body').innerText();
    need(/(?:not found|does not exist|forbidden|access denied)/i.test(body)); hidden(body,r);
  }
  await identity(page,'nonmember');
}
async function anonymous(page,r) {
  for(const path of [C.repo(r),C.repo(r)+'/issues/'+r.issue]) {
    const response=await page.goto(url(path)); const first=response?.request().redirectedFrom();
    const dest=new URL(page.url()); need(response?.status()===200 && response.url()===dest.href && dest.origin===C.origin &&
      dest.pathname===C.login && (!dest.search || dest.searchParams.size===1 && dest.searchParams.get('redirect_to')===path) &&
      first && !first.redirectedFrom() && first.url()===url(path) && first.method()==='GET' &&
      first.frame()===page.mainFrame() && [302,303].includes((await first.response()).status()));
    await page.locator('form input[name=user_name]').waitFor(); await page.locator('form input[name=password]').waitFor();
    hidden(await page.locator('body').innerText(),r);
  }
}
module.exports={signIn,create,privateRepo,membership,read,comment,deny,anonymous};

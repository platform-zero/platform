'use strict';
const assert=require('node:assert/strict'),{execFileSync}=require('node:child_process'),path=require('node:path'),{randomBytes,createHash}=require('node:crypto');
const {launch,issuer}=require('../../journey_core/browser.cjs');
const {origin,login,compose,download}=require('./mail-ui.cjs');
const {fixture,mailbox}=require('../../journey_core/fixtures.cjs');
const {readDraftExport,mailboxRoot,matchesDraft,draftUID}=require('./draft-export.cjs');let stage='start';
async function run(){const b=await launch(origin);try{
 const tag=randomBytes(6).toString('hex'),subj='Field note '+tag,body='Unsent private note '+tag,file='field-'+tag+'.bin',bytes=randomBytes(149),to=mailbox(fixture('sogo','drafts').outsider);
 stage='writer login';const p=await login(b,'owner');stage='compose and attach';await compose(p,to,subj,body,file,bytes);
 stage='save';
 const [save]=await Promise.all([p.waitForResponse(r=>{
   const u=new URL(r.url());
   return u.origin===origin&&u.pathname.startsWith(mailboxRoot+'Mail/0/')&&u.pathname.endsWith('/save')&&
     r.request().method()==='POST'&&!/^multipart\//i.test(r.request().headers()['content-type']);
 }),p.locator('[ng-click="editor.save()"]').click()]);
 assert(save.ok());const saved=await save.json();await p.context().close();
 stage='return to drafts';const fresh=await login(b,'owner');await fresh.getByText('Drafts',{exact:true}).first().click();const item=fresh.locator('md-list-item.sg-message-list-item').filter({hasText:subj});await item.waitFor();
 const [view]=await Promise.all([fresh.waitForResponse(r=>r.ok()&&matchesDraft(new URL(r.url()),origin,'view')),item.click()]);
 const known=view.url();
 stage='read draft';await fresh.getByRole('heading',{name:subj,exact:true}).waitFor();
 const uid=draftUID(known,origin,saved.uid);
 assert.equal(await fresh.locator('md-list-item.sg-message-list-item:visible').count(),1);
 await require('../../journey_core/review.cjs')(fresh,origin);
 stage='download message';const message=await download(fresh,'Download message');
 const sha256=createHash('sha256').update(bytes).digest('hex');
 const check=filename=>execFileSync('python3',['-B',path.join(__dirname,'check_message.py'),filename,subj,to,body,file,sha256]);
 check(message);assert(known);
 stage='other mailbox';const outside=await login(b,'outsider');const denied=await outside.evaluate(async url=>(await fetch(url,{cache:'no-store',redirect:'error'})).status,known);assert([403,404].includes(denied));
 let oidc;
 if(process.env.PW_SOGO_MODE==='sso'){
  stage='unbound and password refused';await login(b,'nonmember');
  const password=await outside.evaluate(async()=> (await fetch('/SOGo/connect',{method:'POST'})).status);assert.equal(password,403);
  stage='native logout and warm return';const oc=fresh.context(), account=issuer+'/realms/p0v3/account/';
  const logoff=async p=>{
    const type=await p.evaluate(async url=> (await fetch(url,{redirect:'manual',cache:'no-store'})).type,mailboxRoot+'logoff');
    assert.equal(type,'opaqueredirect');
    assert(!(await oc.cookies(origin+'/SOGo/')).some(x=>x.httpOnly&&x.path==='/SOGo/'));
  };
  await logoff(fresh);assert((await oc.cookies(account)).some(x=>x.name==='KEYCLOAK_SESSION'));
  const warm=await login(b,'owner',{context:oc,warm:true});
  const landing=new URL(warm.url());
  assert.equal(landing.origin,origin);assert(landing.pathname.startsWith(mailboxRoot));
  // Reuse only the stock mailbox path, never the OAuth query or UI hash.
  landing.search='';landing.hash='';
  const shared=process.env.PW_SHARED_ISSUER_LOGOUT==='1';
  const read=async p=>{
    assert.equal(new URL(p.url()).origin,origin);
    await p.getByText('Drafts',{exact:true}).first().click();
    await p.locator('md-list-item.sg-message-list-item').filter({hasText:subj}).click();
    await p.getByRole('heading',{name:subj,exact:true}).waitFor();
    if(shared && p===warm){
      // SOGo's shipped Resource.download uses XHR POST plus a blob download.
      // Observe the native request, not the browser's resulting blob URL.
      const [response,filename]=await Promise.all([p.waitForResponse(r=>r.ok()&&r.request().method()==='POST'&&
        matchesDraft(new URL(r.url()),origin,'export')),
        download(p,'Download message')]);
      check(filename); return response.url();
    }
    check(await download(p,'Download message'));
  };
  const exported=await read(warm);
  if(shared){
    stage='verify native draft probe before logout';
    await readDraftExport(warm,known,exported,origin,process.env.PW_SITE,check);
  }
  const nativeCookies=async()=> (await oc.cookies(origin+'/SOGo/')).filter(x=>x.httpOnly&&x.path==='/SOGo/');
  const session=await nativeCookies();assert(session.length>0);
  stage='separate issuer and SOGo sign-outs';const issuerUI=require('../keycloak/web.cjs');
  if(shared)await issuerUI.clientLogout(oc,'sogo-web');
  else{const consolePage=await oc.newPage();await consolePage.goto(account);await issuerUI.logout(consolePage);}
  stage='native session after issuer logout';
  const after=await nativeCookies();
  assert(after.length===session.length&&session.every(c=>after.some(a=>a.name===c.name&&a.value===c.value)),
    'issuer logout changed the original native session');
  stage='mailbox landing after issuer logout';const independent=await oc.newPage();independent.setDefaultTimeout(30000);
  if(shared){
    const response=await independent.goto(landing.href);assert(response?.ok());
    const destination=new URL(independent.url());assert.equal(destination.origin,origin);
    assert(destination.pathname.startsWith(mailboxRoot));
  }else await independent.goto(origin+mailboxRoot+'Mail/view');
  stage='draft still available after issuer logout';
  if(shared){
    // Same stock export, different page, original native session; no new OAuth login.
    await readDraftExport(independent,known,exported,origin,process.env.PW_SITE,check,s=>{stage=s;});
  }else await read(independent);
  stage='native logoff';await logoff(independent);
  stage='fresh issuer challenge';const next=await oc.newPage();await next.goto(origin+'/p0/groupware/sign-in');
  await next.locator('#password').waitFor();assert.equal(new URL(next.url()).origin,issuer);
  oidc={native:password,unbound:403,warmPasswordPosts:0,separateLogout:true};
 }
 if(process.env.PW_DRAFT_WITNESS==='1'){
   assert(oidc);
   await require('node:fs/promises').writeFile(path.join(process.env.PW_SITE,'draft.uid'),uid,{flag:'wx',mode:0o600});
 }
 console.log(JSON.stringify({journey:'sogo-private-draft',subject:subj,bytes:bytes.length,sha256,denied,oidc}));
 }finally{await b.close();}}
run().catch(e=>{console.error('SOGo failed:',stage,e.name,String(e.stack).match(/(?:web|mail-ui|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=require('../../full_stack/failure-step.cjs')('sogo',stage);});

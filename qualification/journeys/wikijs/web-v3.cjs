'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,credential,issuerStep}=require('../seafile/browser.cjs');
const wiki='https://wiki.p0.home.arpa',issuer='https://auth.p0.home.arpa';
const callback='/_api/auth/926366d4-050c-4e44-a945-31589a860e55/callback';
const direct=process.env.PW_WIKI_MODE==='direct';
const who='/_api/users/whoami';
const state={};
let step='startup';
const memberNames={'member-a':'handbookalice','member-b':'handbookbob','nonmember':'handbookvisitor'};

async function account(page){
 return page.evaluate(async route=>{
  const res=await fetch(route,{cache:'no-store',redirect:'error'});
  if(!res.ok)return null;
  const p=await res.json();return {authenticated:p.authenticated,id:p.id,name:p.name};
 },who);
}
async function signIn(browser,role,reuse){
 step='stock login '+role;
 const context=reuse||await browser.newContext({viewport:{width:1560,height:1000},serviceWorkers:'block'});
 if(!reuse)await context.route('**/*',r=>[wiki,...(direct?[]:[issuer])].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
 const page=await context.newPage();page.setDefaultTimeout(18000);
 let seen=0,pkce=false,posts=0,registrationRefused=false;
 if(!direct){
  page.on('request',r=>{const u=new URL(r.url()), q=u.searchParams;
   if(u.origin!==issuer)return;
   if(u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='wikijs'&&q.get('redirect_uri')===wiki+callback&&q.get('code_challenge_method')==='S256'&&!!q.get('nonce')&&!!q.get('state');
   if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))posts++;
  });
  page.on('response',r=>{
   const u=new URL(r.url());if(u.origin!==wiki||u.pathname!==callback||!u.searchParams.has('code'))return;
   seen=r.status();
   // The stock page consumes the error parameter before the UI settles.
   const target=new URL(r.headers().location||'/',wiki);
   registrationRefused=target.origin===wiki&&target.pathname==='/login'&&
    target.searchParams.get('error')==='ERR_REGISTRATION_DISABLED';
  });
 }
 await page.goto(wiki+'/login');
 const id=credential(role,direct?'native':'issuer');
 if(direct){
  await page.locator('input[autocomplete=username]').fill(id.user);
  await page.locator('input[autocomplete=current-password]').fill(id.password);
  await page.locator('form:has(input[autocomplete=current-password])').getByRole('button',{name:/^log in$|^sign in$/i}).click();
  await page.waitForURL(u=>u.origin===wiki&&u.pathname!=='/login');
 }else{
  assert.equal(await page.locator('input[autocomplete=current-password]').count(),0);
  await page.getByRole('link',{name:'Member sign-in',exact:true}).click();
  const enrolled=state[role]??(state[role]={});
  for(let i=0;i<120;i++){
   const u=new URL(page.url());
   if(u.origin===issuer)await issuerStep(page,role,id,enrolled,wiki);
   if(u.origin===wiki&&seen)break;
   await page.waitForTimeout(250);
  }
  assert(pkce);
  if(reuse)assert.equal(posts,0);
  if(role==='nonmember'){
   assert([302,303].includes(seen)&&registrationRefused);
   await page.waitForURL(u=>u.origin===wiki&&u.pathname==='/login');
   const user=await account(page);assert(!user?.authenticated);
   return {page,context,seen};
  }
  assert([302,303].includes(seen));
 }
 const user=await account(page);assert(user?.authenticated&&user.id);assert.equal(user.name,memberNames[role]);
 return {page,context,user,seen,posts};
}
const content=(p,text)=>p.locator('.page-contents').getByText(text,{exact:true}).first();
async function save(page,body,{creating,title,slug}={}){
 const edit=page.locator('.editor-markdown .monaco-editor').first();await edit.waitFor();
 await edit.click();await page.keyboard.press('Control+a');await page.keyboard.type(body);
 // Markdown source and render are synchronized together after a debounce.
 // Wait for the stock preview rather than saving the previous editor state.
 const preview=page.locator('.editor-markdown-preview');
 if(!await preview.isVisible())await page.getByRole('button',{name:/^show preview$/i}).click();
 await preview.getByText(body,{exact:true}).first().waitFor();
 const method=creating?'POST':'PATCH';
 const pending=page.waitForResponse(r=>r.request().method()===method&&new URL(r.url()).origin===wiki&&
    /^\/_api\/sites\/[0-9a-f-]{36}\/pages(?:\/[0-9a-f-]{36})?$/.test(new URL(r.url()).pathname));
 await page.getByRole('button',{name:creating?/^create page$/i:/^save and close$/i}).first().click();
 if(creating&&slug!=='home'){
  // A non-home page goes through the stock path and locale confirmation.
  await page.getByRole('button',{name:'Create Folder',exact:true}).click();
  const picker=page.getByRole('dialog');
  await picker.locator('.page-save-dialog-path').getByText('/handbook/',{exact:true}).waitFor();
  await picker.getByRole('button',{name:'Save',exact:true}).click();
 }else if(!creating){
  // The stock site's revision reason is optional, but the dialog still gates saving.
  const reason=page.getByRole('dialog').filter({has:page.getByText('Reason For Change',{exact:true})});
  await reason.getByRole('textbox',{name:'Reason',exact:true}).fill('Refresh handbook instructions.');
  await reason.getByRole('button',{name:'Save',exact:true}).click();
 }
 const result=await pending;
 if(!result.ok()){
  const submitted=result.request().postDataJSON();
  const reply=await result.json().catch(()=>null);
  const categories=['You are not allowed to create a page here.','You are not allowed to assign tags to a page here.'];
  console.error('Wiki page save observation',JSON.stringify({status:result.status(),
   requestedPath:creating?submitted?.path===slug:undefined,
   submittedText:typeof submitted?.content==='string'&&submitted.content.includes(body),
   permission:categories.indexOf(reply?.message)}));
  throw Error('Wiki native page save refused');
 }
 if(creating){const answer=await result.json();assert.equal(answer.ok,true);const row=answer.page;
  assert.equal(row.title,title);assert.equal(row.path,slug);
  const site=new URL(result.url()).pathname.split('/')[3];assert(/^[0-9a-f-]{36}$/.test(site));
  return {id:row.id,site};
 }
}
async function publish(page,slug,title,body){
 step='native editor creates '+(slug==='home'?'home':'handbook page');
 await page.goto(wiki+'/_create/markdown?'+new URLSearchParams({path:slug,title}));
 const record=await save(page,body,{creating:true,title,slug});assert(/^[0-9a-f-]{36}$/.test(record.id));
 await content(page,body).waitFor();return {...record,href:page.url()};
}
async function denied(page,href,body,site,slug){
 // The document response is the SPA shell. Observe the stock browser's
 // actual page-read request, not the shell status or an instantaneous DOM.
 const pending=page.waitForResponse(r=>{
  const u=new URL(r.url());
  return r.request().method()==='GET'&&u.origin===wiki&&u.pathname.startsWith(`/_api/sites/${site}/pages/`)&&
   u.searchParams.get('path')===slug;
 });
 await page.goto(href);assert.equal(new URL(page.url()).origin,wiki);
 const code=(await pending).status();assert([401,403,404].includes(code));
 assert.equal(await content(page,body).count(),0);return code;
}
async function signOut(actor,site){
 const {page,user}=actor;
 // The shipped client calls this site-scoped operation. Confirm the exact
 // native identity before and after, without reading the session cookie.
 assert.equal((await account(page))?.id,user.id);
 const code=await page.evaluate(async id=>(await fetch(`/_api/sites/${id}/auth/logout`,{method:'POST',redirect:'error'})).status,site);
 assert(code>=200&&code<300);
 const after=await account(page);assert(!after?.authenticated);assert.notEqual(after?.id,user.id);
}
async function main(){
 const browser=await launch(wiki), nonce=randomBytes(6).toString('hex');
 const slug=`handbook/field-${nonce}`, title=`Field guide ${nonce}`, original=`Original instructions ${nonce}.`, revised=`Revised instructions ${nonce}.`;
 try{
  const a=await signIn(browser,'member-a');
  const home=await publish(a.page,'home','Handbook home','Find a handbook page using search.');
  const saved=await publish(a.page,slug,title,original);
  const b=await signIn(browser,'member-b');assert.notEqual(a.user.id,b.user.id);
  step='independent native search';await b.page.goto(home.href);await b.page.goto(`${wiki}/_search?q=${encodeURIComponent(title)}`);
  const hit=b.page.locator('.layout-search-results').getByText(title,{exact:true});await hit.click();
  await content(b.page,original).waitFor();
  const published=new URL(b.page.url());assert.equal(published.origin,wiki);
  // Creation can retain the editor's locale-prefixed URL, while stock search
  // uses the effective site locale. Both must resolve the exact saved slug.
  assert([`/${slug}`,`/en/${slug}`].includes(published.pathname));
  step='open native revision editor';
  await b.page.goto(wiki+'/_edit'+published.pathname);
  step='submit native revision';await save(b.page,revised);
  step='observe revised page';await content(b.page,revised).waitFor();
  step='independent readback';await a.page.goto(published.href);await content(a.page,revised).waitFor();
  step='native revision authors';await a.page.getByRole('button',{name:/^history$|^page history$/i}).click();
  await a.page.getByText('handbookalice',{exact:true}).filter({visible:true}).first().waitFor();
  await a.page.getByText('handbookbob',{exact:true}).filter({visible:true}).first().waitFor();
  const other=await signIn(browser,'nonmember');
  step='outsider private resource refusal';const refusal=await denied(other.page,published.href,revised,saved.site,slug);
  step='outsider search refusal';
  const search=other.page.waitForResponse(r=>{
   const u=new URL(r.url());return r.request().method()==='GET'&&u.origin===wiki&&
    u.pathname===`/_api/sites/${saved.site}/pages/search`&&u.searchParams.get('query')===title;
  });
  await other.page.goto(`${wiki}/_search?q=${encodeURIComponent(title)}`);
  const results=await search;assert.equal(results.status(),200);
  const {results:hits,totalHits}=await results.json();assert.deepEqual(hits,[]);assert.equal(totalHits,0);
  assert.equal(await other.page.locator('.layout-search-results').getByText(title,{exact:true}).count(),0);
  if(!direct){
   step='separate issuer and app sign-outs';await signOut(a,saved.site);
   const warm=await signIn(browser,'member-a',a.context);assert.equal(warm.user.id,a.user.id);
   await warm.page.goto(published.href);await content(warm.page,revised).waitFor();
   step='issuer sign-out without ending the Wiki session';
   const issuerPage=await a.context.newPage();
   const issuerAccount=issuer+'/realms/p0v3/account/';
   const issuerSession=async()=>(await a.context.cookies(issuerAccount)).some(c=>c.name==='KEYCLOAK_SESSION');
   assert(await issuerSession());
   await issuerPage.goto(issuer+'/realms/p0v3/protocol/openid-connect/logout?client_id=wikijs');
   if(await issuerSession())await issuerPage.locator('#kc-logout').click();
   for(let i=0;i<40&&await issuerSession();i++)await issuerPage.waitForTimeout(250);
   assert(!await issuerSession());
   await warm.page.reload();await content(warm.page,revised).waitFor();await signOut(warm,saved.site);
   await warm.page.goto(wiki+'/login');await warm.page.getByRole('link',{name:'Member sign-in',exact:true}).click();
   await warm.page.locator('#password').waitFor();assert.equal(new URL(warm.page.url()).origin,issuer);
  }
  console.log(JSON.stringify({journey:'wikijs-v3-handbook',mode:direct?'direct':'sso',refusal,independentRevision:true,authors:true}));
 }finally{await browser.close();}
}
main().catch(e=>{console.error('Wiki 3 failed:',step,e.name,String(e.stack).match(/web-v3\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

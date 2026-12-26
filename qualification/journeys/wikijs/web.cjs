'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert = require('node:assert/strict');
const {randomBytes} = require('node:crypto');
const {launch, credential, issuerStep, origin, issuer} = require('../../journey_core/browser.cjs');
const wiki=origin('wiki');
let stage='launch';
const native=process.env.PW_WIKI_MODE==='direct';

async function signIn(browser,role,reuse=null){
  stage='member sign-in: '+role;
  const context=reuse || await browser.newContext({viewport:{width:1560,height:1000},serviceWorkers:'block'});
  const page=await context.newPage(); page.setDefaultTimeout(supervision.limit(15000));
  if(native){
    const id=credential(role,'native');await page.goto(wiki+'/login');
    await page.locator('input[type=email],input[autocomplete=username],input[type=text]').filter({visible:true}).first().fill(id.user);
    await page.locator('input[type=password]:visible').fill(id.password);
    await page.getByRole('button',{name:/log in|sign in/i}).first().click();
    await page.waitForFunction(()=>location.pathname!=='/login');
    return {page,name:id.user.split('@')[0]};
  }
  const id=credential(role,'issuer'), enrollment={}; let callback,pkce=false,posts=0;
  page.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==issuer)return;
    if(u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='wikijs'&&q.get('redirect_uri')===wiki+'/login/keycloak/callback'&&q.get('code_challenge_method')==='S256'&&!!q.get('state');
    if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))posts++;});
  page.on('response',r=>{const u=new URL(r.url()); if(u.origin===wiki && u.pathname==='/login/keycloak/callback' && r.request().isNavigationRequest()) callback=r.status();});
  await page.goto(wiki+'/login/keycloak');
  for(let i=0;i<supervision.polls(120);i++){
    const origin=new URL(page.url()).origin;
    if(origin===issuer) await issuerStep(page,role,id,enrollment,wiki);
    else if(origin===wiki && callback!==undefined){
      if(role==='nonmember'){
        assert.equal(callback,403); await page.getByText('Handbook membership required',{exact:false}).first().waitFor();
      }else assert([302,303].includes(callback));
      assert(pkce);if(reuse)assert.equal(posts,0);
      return {page,name:id.user};
    }
    await page.waitForTimeout(200);
  }
  throw Error('sign-in incomplete');
}
async function fillEditor(page,text){
  await page.locator('.ck-editor__editable[contenteditable=true]').fill(text);
  // CKEditor's change:data handler debounces the model used by Save. Observe
  // readiness without writing the model or sending a replacement mutation.
  await page.waitForFunction(t=>window.WIKI?.$store?.state.editor.content?.includes(t),text,{timeout:supervision.limit(6000)});
}
async function livePage(page,slug,text){
  await page.waitForURL(u=>u.origin===wiki && [`/en/${slug}`,`/${slug}`].includes(u.pathname));
  await page.locator('.contents').getByText(text,{exact:true}).waitFor();
}
async function publish(page,slug,title,body){
  stage='select visual editor'; await page.goto(`${wiki}/e/en/${slug}`);
  await page.getByText('Visual Editor',{exact:true}).click();
  stage='page properties'; const modal=page.locator('.v-dialog--active');
  await modal.getByLabel('Title',{exact:true}).fill(title);
  await modal.getByRole('button',{name:'OK',exact:true}).click();
  stage='prepare draft'; await fillEditor(page,body);
  stage='publish'; await page.getByRole('button',{name:'Create',exact:true}).click();
  await livePage(page,slug,body);
}
async function gated(page,url,secret){
  const r=await page.goto(url);const u=new URL(page.url());assert.equal(u.origin,wiki);
  // A verified issuer nonmember cannot establish a wiki session. If Wiki.js
  // redirects to login, require that redirect from the resource itself.
  let code=r.status(); if(code!==403){
    assert.equal(u.pathname,'/login'); let req=r.request().redirectedFrom();
    while(req && req.url()!==url)req=req.redirectedFrom();assert(req);code=(await req.response()).status();assert([302,303].includes(code));
  }
  assert.equal(await page.locator('.nav-header input:visible').count(),0);
  assert.equal(await page.getByText(secret,{exact:true}).count(),0);return code;
}
async function run(){
  const browser=await launch(wiki);
  const nonce=randomBytes(6).toString('hex'),phrase='Field guide '+nonce,title='Handbook: '+phrase,slug='handbook/field-'+nonce;
  const body='Original instructions '+nonce+'.',updated='Revised instructions '+nonce+'.';
  try{
    const a=await signIn(browser,'member-a');
    // A new wiki has no home page. Give members a normal search starting point;
    // never hand the second member the private document path as a search result.
    await publish(a.page,'home','Handbook home','Find a handbook page using search.');
    await publish(a.page,slug,title,body);
    const b=await signIn(browser,'member-b');stage='search from home';await b.page.goto(wiki+'/en/home');
    stage='search field'; await b.page.locator('.nav-header input:visible').fill(phrase);
    stage='search result'; const hit=b.page.locator('.search-results-items .v-list-item').filter({hasText:title});await hit.waitFor();
    assert.equal(await hit.locator('.v-list-item__title').innerText(),title);await hit.click();
    stage='search destination'; await b.page.locator('.contents').getByText(body,{exact:true}).waitFor();assert([`/${slug}`,`/en/${slug}`].includes(new URL(b.page.url()).pathname));
    stage='second member edits';await b.page.goto(`${wiki}/e/en/${slug}`);await fillEditor(b.page,updated);
    await b.page.getByRole('button',{name:'Save',exact:true}).click({modifiers:['Control']});await livePage(b.page,slug,updated);
    stage='creator reads change';await a.page.reload();await a.page.locator('.contents').getByText(updated,{exact:true}).waitFor();
    stage='revision authors';await a.page.goto(`${wiki}/h/en/${slug}`);
    for(const [action,actor] of [['Created by',a.name],['Last Edited by',b.name]]){
      await a.page.locator('.v-timeline-item .caption').filter({hasText:action}).getByText(actor,{exact:true}).waitFor();
    }
    const outsider=await signIn(browser,'nonmember');stage='nonmember search entry';const search=await gated(outsider.page,wiki+'/en/home',title);
    stage='nonmember direct page';const direct=await gated(outsider.page,`${wiki}/en/${slug}`,updated);
    let returnSSO;
    if(!native){
      stage='warm member return and sign-outs';const c=a.page.context(),account=issuer+'/realms/p0v3/account/';
      await a.page.goto(wiki+'/logout');assert(!(await c.cookies(wiki)).some(k=>k.name==='jwt'));
      assert((await c.cookies(account)).some(k=>k.name==='KEYCLOAK_SESSION'));
      const warm=await signIn(browser,'member-a',c);
      const read=async()=>{await warm.page.goto(`${wiki}/en/${slug}`);await warm.page.locator('.contents').getByText(updated,{exact:true}).waitFor();};
      stage='warm readback';await read();
      stage='issuer logout';const control=await c.newPage();await control.goto(issuer+'/realms/p0v3/protocol/openid-connect/logout?client_id=wikijs');
      const confirm=control.locator('#kc-logout').or(control.getByRole('button',{name:/log\s*out|sign\s*out/i})).first();
      if((await c.cookies(account)).some(k=>k.name==='KEYCLOAK_SESSION'))await confirm.click();
      for(let i=0;i<supervision.polls(30)&&(await c.cookies(account)).some(k=>k.name==='KEYCLOAK_SESSION');i++)await control.waitForTimeout(250);
      assert(!(await c.cookies(account)).some(k=>k.name==='KEYCLOAK_SESSION'));
      stage='after issuer logout';await read();await warm.page.goto(wiki+'/logout');assert(!(await c.cookies(wiki)).some(k=>k.name==='jwt'));
      const challenge=await c.newPage();await challenge.goto(wiki+'/login/keycloak');await challenge.locator('#password').waitFor();assert.equal(new URL(challenge.url()).origin,issuer);
      returnSSO={pkce:true,warmPasswordPosts:0,separateLogout:true};
    }
    console.log(JSON.stringify({journey:'wikijs-handbook',slug,creator:a.name,editor:b.name,nonmemberCallback:native?undefined:403,searchEntry:search,direct,returnSSO}));
  }finally{await browser.close();}
}
run().catch(e=>{console.error('Wiki.js failed:',stage,e.name,String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});

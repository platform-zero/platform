'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const {credential,issuerStep,returningStep,origin,issuer}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
const {readComment}=require('./readback.cjs');
const app=origin('forgejo');
const entry=app+'/user/login';
const callback=app+'/user/oauth2/p0/callback';
const authorization=issuer+'/realms/p0v3/protocol/openid-connect/auth';
const roles={owner:['owner','fjowner'],collaborator:['reader','fjcollab'],
  nonmember:['outsider','fjvisitor'],excluded:['nonmember','fjexcluded']};

function bindings(grant){
  const subjects=grant?grant.binding.subjects:JSON.parse(readFileSync(join(process.env.PW_SITE,'forgejo-subs'),'utf8'));
  assert.equal(Object.keys(subjects).length,4);
  const names={};
  for(const [role,[,login]] of Object.entries(roles)){
    const value=subjects[login];
    assert.match(value,/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/);
    names[role]=value;
  }
  assert.equal(new Set(Object.values(names)).size,4);
  return names;
}
async function context(browser){
  const c=await browser.newContext({serviceWorkers:'block',viewport:{width:1480,height:960}});
  await c.route('**/*',r=>[app,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  c.setDefaultTimeout(supervision.limit(30000));
  c.setDefaultNavigationTimeout(supervision.limit(60000));
  return c;
}
async function start(page){
  if(page.url()!==entry)return;
  assert.equal(await page.locator('input[type=password]:visible').count(),0);
  await page.locator(`a[href="/user/oauth2/p0"],a[href="${app}/user/oauth2/p0"]`).first().click();
}
async function identity(page,subject){
  const reply=await page.goto(app+'/user/settings');
  assert.equal(reply.status(),200);
  assert.equal(page.url(),app+'/user/settings');
  assert.equal(await page.locator('input[name=name]').inputValue(),subject);
}
// Check the authorization request and its own callback together. A session
// cookie, a login page or a 200 from the refusal page cannot prove admission.
function exchange(page){
  const requests=[],callbacks=[];
  let passwords=0,local=0;
  page.on('request',r=>{
    const u=new URL(r.url());
    if(r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password')){
      if(u.origin===issuer)passwords++;
      if(u.origin===app)local++;
    }
    if(r.isNavigationRequest()&&u.origin+u.pathname===authorization)requests.push(u.searchParams);
  });
  page.on('response',r=>{
    const u=new URL(r.url());
    if(r.request().isNavigationRequest()&&u.origin+u.pathname===callback)callbacks.push(r);
  });
  return {callbacks,check(warm,denied){
    assert.equal(requests.length,1);assert.equal(callbacks.length,1);
    const [params]=requests,[reply]=callbacks;
    for(const [key,value] of Object.entries({client_id:'forgejo-web',redirect_uri:callback,
      response_type:'code',code_challenge_method:'S256'}))assert.deepEqual(params.getAll(key),[value]);
    assert.match(params.get('code_challenge'),/^[A-Za-z0-9_-]{43}$/);
    const returned=new URL(reply.url()).searchParams;
    assert(params.get('state')&&returned.get('code')&&!returned.has('error'));
    assert.deepEqual(returned.getAll('state'),[params.get('state')]);
    assert.equal(local,0);assert.equal(passwords,warm?0:1);
    assert(denied?reply.status()===200:[302,303].includes(reply.status()));
  }};
}
function suite(grant=null){
  const names=bindings(grant),states=new Map();
  if(grant){
    assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
    assert.equal(grant.binding.journey,'forgejo.collaborate');
    for(const [role,[alias,user]] of Object.entries(roles)){
      assert.equal(grant[alias].subject,names[role]);assert.equal(grant[alias].user,user);
    }
  }
  const principal=alias=>grant?grant[alias]:credential(alias,'issuer');
  function begin(role){
    assert(!states.has(role));
    const id=principal(roles[role][0]);
    states.set(role,grant?{secret:id.secret,password:id.password,singleLogin:true}:{});
  }
  async function enter(c,role,warm=false){
    const [alias,user]=roles[role],id=principal(alias);
    const denied=role==='excluded';
    assert.equal(id.user,user);
    assert.equal((await c.cookies(app)).length,0);
    const page=await c.newPage(),proof=exchange(page);
    await page.goto(entry);
    await start(page);
    const deadline=supervision.until(Date.now(),120000);
    while(!proof.callbacks.length){
      assert(Date.now()<deadline,'issuer callback absent');
      if(!warm&&new URL(page.url()).origin===issuer){
        if(grant)await returningStep(page,user,states.get(role));
        else await issuerStep(page,alias,id,states.get(role),app);
      }
      await page.waitForTimeout(200);
    }
    proof.check(warm,denied);
    if(grant&&!warm)assert(states.get(role).submitted&&states.get(role).otpSubmitted);
    if(denied){
      await page.getByText('Account is suspended',{exact:true}).waitFor();
      await page.goto(app+'/user/settings');
      assert.equal(new URL(page.url()).origin,app);
      assert.equal(new URL(page.url()).pathname,'/user/login');
      assert.equal(await page.locator('input[name=name]').count(),0);
    }else{
      await page.waitForURL(u=>u.origin===app&&!u.pathname.startsWith('/user/oauth2/')&&u.pathname!=='/user/login');
      await identity(page,names[role]);
    }
    return page;
  }
  async function login(browser,role){
    assert(Object.hasOwn(roles,role)&&role!=='excluded'&&!states.has(role));
    begin(role);
    return enter(await context(browser),role);
  }
  async function warmAccount(browser,role,first){
    const c=await context(browser),[alias]=roles[role];
    const id=principal(alias),previous=states.get(role);
    const state=grant?{...previous,submitted:false,otpSubmitted:false}:previous;
    const account=await accountPage(c,id,state,first&&!grant,{role:alias,email:mailbox(id.user)});
    assert.equal(account.subject,names[role]);
    return {c,account};
  }
  async function finish(browser,peer,issue,comment,mark=()=>{}){
    mark('returning account');
    await peer.context().close();
    const {c,account}=await warmAccount(browser,'collaborator',false);
    mark('warm return');
    const page=await enter(c,'collaborator',true);
    assert.equal((await page.goto(issue)).status(),200);
    await readComment(page,{issue,comment,author:names.collaborator});
    mark('suspended admission');
    begin('excluded');
    const excluded=await warmAccount(browser,'excluded',true);
    await enter(excluded.c,'excluded',true);
    await excluded.c.close();
    mark('issuer logout');
    await logout(account.page);
    await identity(page,names.collaborator);
    mark('application logout');
    const out=page.getByRole('button',{name:'Sign out',exact:true,includeHidden:true}).last();
    if(!await out.isVisible())await page.locator('details').filter({has:out}).locator('summary').first().click();
    const [reply]=await Promise.all([
      page.waitForResponse(r=>r.url()===app+'/user/logout'&&r.request().method()==='POST'),out.click(),
    ]);
    assert([302,303].includes(reply.status()));
    mark('reprompt');
    const challenge=await c.newPage();
    await challenge.goto(issue);
    if(new URL(challenge.url()).origin===app){
      assert.equal(new URL(challenge.url()).pathname,'/user/login');
      await challenge.locator(`a[href="/user/oauth2/p0"],a[href="${app}/user/oauth2/p0"]`).first().click();
    }
    await challenge.locator('#username').waitFor();
    assert.equal(new URL(challenge.url()).origin,issuer);
  }
  async function commission(browser,mark){
    assert(!grant&&process.env.PW_CA_FRESH==='1');
    const result={};
    for(const [role,[alias,user]] of Object.entries(roles)){
      mark(role==='excluded'?'suspended-admission':role+'-login');
      begin(role);
      if(role==='excluded'){
        const {c,account}=await warmAccount(browser,role,true);
        try{await enter(c,role,true);await logout(account.page);}finally{await c.close();}
      }else{
        // The owner and visitor have no profile-console permission. Require
        // each native identity; the guest also witnesses the collaborator's
        // second native login on the same account, not two issuer sessions.
        const cold=await context(browser);
        try{await enter(cold,role);}finally{await cold.close();}
        if(role==='collaborator'){
          const {c,account}=await warmAccount(browser,role,false);
          try{await enter(c,role,true);await logout(account.page);}finally{await c.close();}
        }
      }
      const {password,secret}=states.get(role);assert(password&&secret);
      result[alias]={user,password,secret:secret.replace(/\s/g,'').toUpperCase()};
    }
    return result;
  }
  return {names,login,finish,commission};
}
module.exports={suite};

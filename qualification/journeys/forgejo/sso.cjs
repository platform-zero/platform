'use strict';
// Drive the shipped Forgejo OIDC login. Only public identifiers and phase results leave the browser.
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {credential,issuerStep}=require('../seafile/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const app='https://forgejo.p0.home.arpa', issuer='https://auth.p0.home.arpa';
const callback='/user/oauth2/p0/callback', userinfo='/user/settings';
const startLink='a[href="/user/oauth2/p0"],a[href="'+app+'/user/oauth2/p0"]';
const roles={owner:['owner','fjowner'],collaborator:['reader','fjcollab'],nonmember:['outsider','fjvisitor'],excluded:['nonmember','fjexcluded']};
function suite(){
  const subs=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'forgejo-subs'),'utf8'));
  assert.equal(Object.keys(subs).length,4);const names={},states={};
  for(const [role,[,login]] of Object.entries(roles)){names[role]=subs[login];assert.match(names[role],/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/);states[role]={};}
  assert.equal(new Set(Object.values(names)).size,4);
  async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1480,height:960}});
    await c.route('**/*',r=>[app,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
  async function identity(p,role){
    const res=await p.goto(app+userinfo);assert.equal(res.status(),200);assert.equal(new URL(p.url()).pathname, userinfo);
    assert.equal(await p.locator('input[name=name]').inputValue(),names[role]);
    // The Web session is for Desk settings and issue pages, not an API credential.
    // guest.sh independently compares this collaborator's numeric row on both OIDC logins.
  }
  async function enter(c,role,warm=false,deny=false){
    assert.equal((await c.cookies(app)).length,0);const [user,login]=roles[role],id=credential(user,'issuer');assert.equal(id.user,login);
    const p=await c.newPage();p.setDefaultTimeout(18000);p.setDefaultNavigationTimeout(45000);
    let auth=false,callbackStatus=0,issuerPasswords=0,appPasswords=0;
    p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;
      if(r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password')){if(u.origin===issuer)issuerPasswords++;if(u.origin===app)appPasswords++;}
      if(r.isNavigationRequest()&&u.origin===issuer&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth')auth||=
        q.get('client_id')==='forgejo-web'&&q.get('redirect_uri')===app+callback&&q.get('response_type')==='code'&&q.get('code_challenge_method')==='S256'&&/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')||'')&&!!q.get('state');});
    p.on('response',r=>{const u=new URL(r.url());if(r.request().isNavigationRequest()&&u.origin===app&&u.pathname===callback&&u.searchParams.has('code')&&u.searchParams.has('state'))callbackStatus=r.status();});
    await p.goto(app+'/user/login');
    for(let i=0;i<160;i++){
      const u=new URL(p.url());
      if(u.origin===issuer){if(!warm)await issuerStep(p,user,id,states[role],app);}
      else if(u.origin===app){
        if(deny && callbackStatus===200 && await p.getByText('Account is suspended',{exact:true}).isVisible())break;
        if(!deny && [302,303].includes(callbackStatus) && !u.pathname.startsWith('/user/oauth2/'))break;
        if(u.pathname==='/user/login'&&!callbackStatus){assert.equal(await p.locator('input[type=password]:visible').count(),0);const link=p.locator(startLink).first();if(await link.isVisible())await link.click();}
      }
      await p.waitForTimeout(180);
    }
    if(!auth || !callbackStatus)console.error('Forgejo OIDC observation',role,JSON.stringify({auth,callbackStatus,issuerPasswords,appPasswords}));
    assert(auth);assert.equal(appPasswords,0);if(warm)assert.equal(issuerPasswords,0);else assert(issuerPasswords>0);
    if(deny){assert.equal(callbackStatus,200);await p.getByText('Account is suspended',{exact:true}).waitFor();await p.goto(app+userinfo);
      assert.equal(new URL(p.url()).pathname,'/user/login');assert.equal(await p.locator('input[name=name]').count(),0);}
    else{assert([302,303].includes(callbackStatus));await identity(p,role);}
    return p;
  }
  async function login(b,role){return enter(await context(b),role);}
  async function finish(b,peer,issue,comment){
    await peer.context().close();
    const c=await context(b),cred=credential('reader','issuer');const a=await accountPage(c,cred,states.collaborator,false,{role:'reader',email:cred.user+'@p0.home.arpa'});
    assert.equal(a.subject,names.collaborator);const p=await enter(c,'collaborator',true);
    assert.equal((await p.goto(issue)).status(),200);assert.equal(p.url(),issue);await p.locator('.comment-body .render-content').getByText(comment,{exact:true}).waitFor();
    const ex=await context(b),no=credential('nonmember','issuer');const denied=await accountPage(ex,no,states.excluded,true,{role:'nonmember',email:no.user+'@p0.home.arpa'});
    assert.equal(denied.subject,names.excluded);await enter(ex,'excluded',true,true);await ex.close();
    await logout(a.page);await identity(p,'collaborator');
    const out=p.getByRole('button',{name:'Sign out',exact:true,includeHidden:true}).last();
    if(!await out.isVisible())await p.locator('details').filter({has:out}).locator('summary').first().click();
    const [signedOut]=await Promise.all([p.waitForResponse(r=>r.url()===app+'/user/logout'&&r.request().method()==='POST'),out.click()]);assert([302,303].includes(signedOut.status()));
    await p.goto(issue);if(new URL(p.url()).origin===app){assert.equal(new URL(p.url()).pathname,'/user/login');await p.locator(startLink).first().click();}
    await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
    return {issuerSub:a.subject,warmReturn:true,excludedAdmission:'suspended; no Forgejo settings session',issuerLogout:true,forgejoLogout:true,reprompt:true};
  }
  return {names,login,finish};
}
module.exports={suite};

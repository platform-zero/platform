'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert = require('node:assert/strict');
const {credential,issuerStep,returningStep,origin:route,issuer} = require('../../journey_core/browser.cjs');
const origin = route('groupware');
const {fixture,mailActors}=require('../../journey_core/fixtures.cjs');

const profiles={};
let grant;
function returning(actors){
  assert(!grant&&!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
  const delivery=process.env.PW_SOGO_DELIVERY;
  assert(delivery===undefined||delivery==='shared');
  assert.equal(actors.binding.journey,delivery?'mailserver.local-delivery':'sogo.save-draft');grant=actors;
}
function enrolled(){
  return Object.fromEntries(Object.entries(profiles).map(([role,{password,secret}])=>{
    const {user}=credential(role,'issuer');assert(password&&secret);
    return [role,{user,password,secret:secret.replace(/\s/g,'').toUpperCase()}];
  }));
}
async function ssoLogin(browser,role,{context,warm=false}={}) {
  const c=context||await browser.newContext({serviceWorkers:'block',viewport:{width:1540,height:950}});
  if(!context)await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const p=await c.newPage();p.setDefaultTimeout(supervision.limit(15000));p.setDefaultNavigationTimeout(supervision.limit(50000));
  const id=grant?grant[role]:credential(role,'issuer');
  const profile=grant?{password:id.password,secret:id.secret,singleLogin:true,lastCode:profiles[role]?.lastCode}:profiles[role]??={};
  if(grant&&!warm)profiles[role]=profile;
  let pkce=false,callback=0,posts=0;
  p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==issuer)return;
    if(u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='sogo-web'&&q.get('redirect_uri')===origin+'/p0/groupware/callback'&&q.get('code_challenge_method')==='S256'&&!!q.get('nonce')&&!!q.get('state');
    if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password')) posts++;});
  p.on('response',r=>{const u=new URL(r.url());if(u.origin===origin&&u.pathname==='/p0/groupware/callback'&&u.searchParams.has('code'))callback=r.status();});
  await p.goto(origin+'/SOGo/');await p.getByRole('link',{name:'Sign in with Keycloak',exact:true}).click();
  const actor=(process.env.PW_SOGO_DELIVERY?mailActors():fixture('sogo','drafts'))[role];
  assert(role==='nonmember'||actor,'unbound mailbox role');
  for(let i=0;i<supervision.polls(175);i++){
    const u=new URL(p.url());
    if(u.origin===issuer){
      if(warm&&grant)assert(!await p.locator('#password,input[name=otp]').first().isVisible());
      else if(grant)await returningStep(p,id.user,profile);
      else await issuerStep(p,role,id,profile,origin);
    }
    if(u.origin===origin&&callback){
      console.error('SOGo OIDC decision',JSON.stringify({pkce,callback,passwordPosts:posts}));
      assert(pkce);assert.equal(posts===0,warm);
      if(grant&&!warm)assert(posts===1&&profile.submitted&&profile.otpSubmitted);
      assert([303,403].includes(callback),`callback status ${callback}`);
      if(role==='nonmember'){assert.equal(callback,403);assert(!(await c.cookies(origin+'/SOGo/')).some(x=>x.httpOnly&&x.path==='/SOGo/'));return p;}
      assert.equal(callback,303);await p.waitForURL(x=>x.pathname.startsWith('/SOGo/so/'+actor+'/'));
      await p.getByText('Drafts',{exact:true}).first().waitFor();return p;
    }
    await p.waitForTimeout(250);
  }
  throw Error('SOGo OIDC login incomplete');
}
async function login(browser, role,options) {
  if(process.env.PW_SOGO_MODE==='sso')return ssoLogin(browser,role,options);
  const c = await browser.newContext({serviceWorkers:'block', viewport:{width:1540,height:950}});
  await c.route('**/*', r=>new URL(r.request().url()).origin===origin ? r.continue() : r.abort());
  const p=await c.newPage(); p.setDefaultTimeout(supervision.limit(15000));
  const id=credential(role,'native'); assert.equal((await p.goto(origin+'/SOGo/')).status(),200);
  await p.locator('[ng-model="app.creds.username"]:visible').fill(id.user);
  await p.locator('#passwordField:visible').fill(id.password);
  await p.getByRole('button',{name:'Connect',exact:true}).click();
  await p.waitForURL(u=>u.pathname.startsWith('/SOGo/so/'+id.user+'/'));
  await p.goto(origin+'/SOGo/so/'+id.user+'/Mail/view');
  await p.getByText('Drafts',{exact:true}).first().waitFor();
  return p;
}

async function compose(p,to,subject,body,filename,bytes) {
  await p.locator('md-fab-trigger button').click();
  await p.locator('[ng-click="mailbox.newMessage($event)"]:visible').click();
  const recipient=p.locator('[ng-model="editor.message.editable.to"] input:visible').first();
  await recipient.fill(to); await recipient.press('Enter');
  await p.locator('input[ng-model="editor.message.editable.subject"]').fill(subject);
  await p.locator('textarea[name=content]').fill(body);
  // Both the attachment and explicit Save use /save. Wait for the upload
  // callback to bind the returned attachment link before the next action.
  const [upload]=await Promise.all([p.waitForResponse(r=>{
    const u=new URL(r.url());
    return u.origin===origin&&u.pathname.endsWith('/save')&&r.request().method()==='POST'&&
      /^multipart\/form-data;/i.test(r.request().headers()['content-type']);
  }),p.locator('#fileInput').setInputFiles({name:filename,mimeType:'application/octet-stream',buffer:bytes})]);
  assert(upload.ok());
  const {lastAttachmentAttrs:attrs,uid}=await upload.json();
  assert(Array.isArray(attrs)&&attrs.length===1&&attrs[0].filename===filename);
  const chip=p.locator('.sg-mail-editor-attachments').getByRole('link',{name:filename,exact:true});
  await chip.waitFor();
  assert.equal(await chip.getAttribute('href'),attrs[0].url);
  return {uid,url:upload.url()};
}
async function download(p,action,observe=()=>{}) {
  await p.getByRole('button',{name:'More mail options',exact:true}).click();
  const [dl]=await Promise.all([p.waitForEvent('download'),p.getByText(action,{exact:true}).click()]);
  assert.equal(await dl.failure(),null); const filename=await dl.path(); observe(dl.url()); return filename;
}
module.exports={origin,login,compose,download,returning,enrolled};

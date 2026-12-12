'use strict';
const assert = require('node:assert/strict');
const {credential,issuerStep} = require('../seafile/browser.cjs');
const origin = 'https://groupware.p0.home.arpa';

const issuer='https://auth.p0.home.arpa', profiles={};
async function ssoLogin(browser,role,{context,warm=false}={}) {
  const c=context||await browser.newContext({serviceWorkers:'block',viewport:{width:1540,height:950}});
  if(!context)await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const p=await c.newPage();p.setDefaultTimeout(15000);p.setDefaultNavigationTimeout(50000);
  const id=credential(role,'issuer'),profile=profiles[role]??={};
  let pkce=false,callback=0,posts=0;
  p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==issuer)return;
    if(u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='sogo-web'&&q.get('redirect_uri')===origin+'/p0/groupware/callback'&&q.get('code_challenge_method')==='S256'&&!!q.get('nonce')&&!!q.get('state');
    if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password')) posts++;});
  p.on('response',r=>{const u=new URL(r.url());if(u.origin===origin&&u.pathname==='/p0/groupware/callback'&&u.searchParams.has('code'))callback=r.status();});
  await p.goto(origin+'/SOGo/');await p.getByRole('link',{name:'Sign in with Keycloak',exact:true}).click();
  const actor=process.env.PW_SOGO_DELIVERY==='shared' ? {owner:'postwriter',reader:'postreader',outsider:'postvisitor'}[role] : process.env.PW_SOGO_DELIVERY==='sso' ? {owner:'alice',reader:'bob',outsider:'outsider'}[role] : role==='owner'?'groupwriter':'groupvisitor';
  for(let i=0;i<175;i++){
    const u=new URL(p.url());
    if(u.origin===issuer)await issuerStep(p,role,id,profile,origin);
    if(u.origin===origin&&callback){
      console.error('SOGo OIDC decision',JSON.stringify({pkce,callback,passwordPosts:posts}));
      assert(pkce);assert.equal(posts===0,warm);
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
  const p=await c.newPage(); p.setDefaultTimeout(15000);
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
  const upload=p.waitForResponse(r=>r.request().method()==='POST'&&/\/save(?:\?|$)/.test(r.url()));
  await p.locator('#fileInput').setInputFiles({name:filename,mimeType:'application/octet-stream',buffer:bytes});
  assert((await upload).ok());
}
async function download(p,action) {
  await p.getByRole('button',{name:'More mail options',exact:true}).click();
  const [dl]=await Promise.all([p.waitForEvent('download'),p.getByText(action,{exact:true}).click()]);
  assert.equal(await dl.failure(),null); return await dl.path();
}
module.exports={origin,login,compose,download};

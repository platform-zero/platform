'use strict';
// Follow the actual Element client. Keep codes, state and cookies inside the fresh browser.
const assert=require('node:assert/strict'),fs=require('node:fs');
const {credential,issuer:auth,origin}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
const {chat,hs,statePath,login,mxid,note}=require('./client.cjs');
const mas=origin('matrix-auth');
const upstream='/upstream/callback/01HFVBY12TMNTYTBV8W921M5FA';
function witness(){
  let request=false,returned=false,pkce=false;
  return {observe:p=>p.on('request',r=>{const u=new URL(r.url());
    if(u.origin===auth&&u.pathname==='/realms/p0v3/protocol/openid-connect/auth'&&u.searchParams.get('client_id')==='matrix-mas'){
      request=u.searchParams.get('redirect_uri')===mas+upstream;pkce=u.searchParams.get('code_challenge_method')==='S256'&&!!u.searchParams.get('code_challenge');
    }
    if(u.origin===mas&&u.pathname===upstream&&u.searchParams.has('code')&&u.searchParams.has('state'))returned=true;
  }),check:()=>{assert(request,'missing MAS client request');assert(pkce,'missing upstream PKCE');assert(returned,'missing MAS callback');}};
}
async function who(p){return p.evaluate(async expected=>{
  if(location.origin!==expected)throw Error('unexpected Element origin');
  const sdk=window.mxMatrixClientPeg?.get();if(!sdk?.getDeviceId())throw Error('missing signed-in client');
  const account=await sdk.whoami();return account.user_id;
},chat);}
async function returning(b){
  const role='member-a',cold=witness(),warm=witness();
  note('cold Element to MAS to issuer');const p=await login(b,role,{observe:cold.observe});cold.check();
  const original=await who(p);assert.equal(original,mxid(role));note('set up the original member’s device verification key');
  const recoveryKey=await require('./device-key.cjs').create(p);await p.context().close();
  note('warm issuer using separate account-console client');const c=await b.newContext();
  const state=JSON.parse(fs.readFileSync(statePath(role),'utf8')),id=credential(role,'issuer');
  const account=await accountPage(c,id,state,false,{role,email:mailbox(id.user)});
  assert.equal(account.subject,fs.readFileSync(require('node:path').join(process.env.PW_SITE,'element-sub'),'utf8').trim());
  assert.equal((await c.cookies([chat,mas,'https://'+hs])).length,0,'expected no destination or MAS session');
  note('fresh Element and MAS return without credentials');const page=await login(b,role,{context:c,observe:warm.observe,warm:true,recoveryKey});warm.check();
  assert.equal(await who(page),original);return {page,account,receipt:{issuerSubject:account.subject,matrixId:original,coldAndWarmMasCallback:true}};
}
async function finish({page:p,account}){
  const c=p.context();note('end issuer session');await logout(account.page);
  note('end MAS browser session');const m=await c.newPage();await m.goto(mas+'/account/');
  await m.getByRole('button',{name:'Sign out of account',exact:true}).click();
  const [end]=await Promise.all([m.waitForResponse(r=>new URL(r.url()).origin===mas && r.request().method()==='POST' && new URL(r.url()).pathname.includes('graphql') && (r.request().postData()||'').includes('endBrowserSession')),
    m.getByRole('dialog').getByRole('button',{name:'Sign out',exact:true}).click()]);
  // The MAS SPA reloads as soon as this mutation succeeds, so its old CDP
  // response body may no longer exist. Verify the consequential loss of access.
  assert(end.ok());await m.waitForTimeout(300);await m.goto(mas+'/account/');
  for(let i=0;i<100;i++){
    const u=new URL(m.url());if(u.origin===auth&&await m.locator('#username').isVisible())break;
    if(u.origin===mas){const go=m.getByRole('button',{name:/^(Continue|Sign in)$/}).first();if(await go.isVisible())await go.click();}
    await m.waitForTimeout(200);
  }
  assert.equal(new URL(m.url()).origin,auth);assert(await m.locator('#username').isVisible());
  note('sign out of Element');await p.getByRole('button',{name:'User menu',exact:true}).click();
  await p.getByText('All settings',{exact:true}).click();await p.getByText('Remove this device',{exact:true}).click();
  // The pinned Web client stacks its destructive confirmation above Settings;
  // it is not the Settings dialog's own Remove button.
  await p.getByText('Are you sure you want to remove this device?',{exact:true}).waitFor();
  await p.getByText('Remove this device',{exact:true}).last().click();
  // No cookie deletion or storage clearing. Follow the now signed-out client again.
  const entry=p.getByText('Sign in',{exact:true}).last();
  await entry.waitFor({state:'visible',timeout:30000});assert(!(await p.getByRole('button',{name:'User menu',exact:true}).isVisible()));
  await entry.click();for(let i=0;i<90;i++){
    const origin=new URL(p.url()).origin;
    if(origin===auth&&await p.locator('#username').isVisible())return {issuerLogout:true,masLogout:true,elementLogout:true,reprompt:true};
    const go=p.getByRole('button',{name:'Continue',exact:true});if(origin===chat&&await go.isVisible())await go.click();await p.waitForTimeout(200);
  }throw Error('signed-out Element did not require a fresh issuer login');
}
module.exports={returning,finish,who};

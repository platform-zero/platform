'use strict';
const supervision=require('../../journey_core/progress.cjs');
// Drive only the visible IdP/MAS forms in the stock app's own Android Chrome Custom Tab.
// Element X retains its OAuth session, redirect and device keys; no tokens are read or copied.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {credential,issuer,origin}=require('../../journey_core/browser.cjs');
const {attach,issuerForm,drive}=require('../../journey_core/phone-tab.cjs');
const mas=origin('matrix-auth');
// MAS can close the tab before Playwright's click promise resolves. Observe
// the form submission on the original page, never retry an uncertain click.
function consent(p,{timeout=3000,deadline=Infinity,mark=()=>{}}={}){
  const attempted=new Set();
  let armed=false,posted=false;
  async function advance(){
    if(posted||armed)return;
    const page=new URL(p.url());
    assert.equal(page.origin,mas);
    const grant=/^\/consent\/[^/]+$/.test(page.pathname);
    mark(grant?'tab-consent-form':'tab-consent');
    for(const label of ['Skip','Allow','Continue']){
      const button=p.getByRole('button',{name:label,exact:true});
      if(!await button.isVisible())continue;
      const action=page.pathname+':'+label;
      if(attempted.has(action)||!await button.isEnabled())return;
      // A redirect can commit between the URL read and the role queries.
      // Discard only an unacted-on observation, never an attempted grant.
      if(p.url()!==page.href){
        assert(!grant&&new URL(p.url()).origin===mas,'unexpected MAS navigation');
        return;
      }
      attempted.add(action);
      assert(performance.now()<deadline,'expired MAS action window');
      if(grant){assert.notEqual(label,'Skip');armed=true;}
      const click=()=>button.evaluate((el,expected)=>{
        if(location.href!==expected.href||!el.isConnected||el.disabled||!el.getClientRects().length)
          throw Error('stale MAS control');
        if(expected.grant&&(!el.form||el.form.method!=='post'||el.form.action!==location.href))
          throw Error('unexpected MAS consent form');
        el.click();
      },{href:page.href,grant});
      mark('tab-consent-action');
      if(!grant)return click();
      await require('./client.cjs').grantPost(p,page.href,click,{timeout,deadline,mark});
      posted=true;
      return;
    }
  }
  return {advance,posted:()=>posted};
}
async function run(mark){
  const direct=process.argv.includes('--direct');
  const p=await attach(Number(process.argv[2]),[direct?mas:issuer],mark);
  const end=supervision.until(performance.now(),direct?115000:90000);
  const approval=consent(p,{deadline:end,mark});
  if(direct){
    const id=credential('member-b','native');assert.equal(id.user,'chatbob');
    let submitted=false;
    while(performance.now()<end&&!p.isClosed()){
      if(approval.posted())break;
      const u=new URL(p.url());if(u.origin!==mas){assert.notEqual(u.origin,issuer);break;}
      const password=p.locator('input[name=password]'),user=p.locator('input[name=username]');
      if(!submitted&&await user.isVisible()&&await password.isVisible()){
        await user.fill(id.user);await password.fill(id.password);assert.equal(new URL(p.url()).origin,mas);
        submitted=true;await password.press('Enter');
      }else if(submitted&&!await password.isVisible()){
        await approval.advance();
      }
      await new Promise(r=>setTimeout(r,220));
    }
    assert(submitted && approval.posted(),'native login and real MAS consent required');
    return; // The caller also requires native Chats and an encrypted reply.
  }
  mark('tab-issuer');const id=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'phone-issuer')));
  assert.equal(id.user,require('./client.cjs').users['member-b']);
  const state={user:id.user,secret:id.secret,lastCode:id.last,password:id.password};
  while(performance.now()<end&&!p.isClosed()&&!approval.posted()){
    const u=new URL(p.url());
    if(u.origin===issuer){
      await issuerForm(p,state,mark);
    }else if(u.origin===mas){
      mark('tab-consent');
      assert(state.submitted&&state.otpSubmitted);
      await approval.advance();
    }else {mark('tab-origin');throw Error('unexpected tab origin');}
    await new Promise(r=>setTimeout(r,200));
  }
  // The caller checks the native activity and user-visible room, not CDP disconnection as success.
  if(!approval.posted()){
    if(p.isClosed())mark('tab-closed');
    else if(state.otpSubmitted&&new URL(p.url()).origin===issuer&&await p.locator('#input-error-otp-code,#input-error,.pf-v5-c-alert__title').first().isVisible())mark('tab-refused');
    throw Error('app authorization not observed');
  }
}
if(require.main===module)drive('element',run);
module.exports={consent};

'use strict';
// Drive only the visible IdP/MAS forms in the stock app's own Android Chrome Custom Tab.
// Element X retains its OAuth session, redirect and device keys; no tokens are read or copied.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {connectPhoneTab,issuerStep,chat,credential,issuer,origin}=require('../../journey_core/browser.cjs');
const mas=origin('matrix-auth');
let phase='tab-transport';
async function run(){
  const port=Number(process.argv[2]);assert.ok(Number.isInteger(port)&&port>0&&port<65536);
  const b=await connectPhoneTab(port);
  const direct=process.argv.includes('--direct');
  phase='tab-authority';let tabs=[];
  for(let i=0;i<40;i++){
    tabs=b.contexts().flatMap(c=>c.pages()).filter(p=>new URL(p.url()).origin===(direct?mas:issuer));
    if(tabs.length)break;await new Promise(r=>setTimeout(r,250));
  }
  assert.equal(tabs.length,1);assert(await tabs[0].evaluate(()=>isSecureContext));
  if(direct){
    const p=tabs[0],id=credential('member-b','native');assert.equal(id.user,'chatbob');
    p.setDefaultTimeout(12000);let submitted=false,consentPost=false;
    p.on('request',r=>{const u=new URL(r.url());if(submitted&&u.origin===mas&&/^\/consent(?:\/|$)/.test(u.pathname)&&r.method()==='POST')consentPost=true;});
    const deadline=Date.now()+115000;
    while(Date.now()<deadline&&!p.isClosed()){
      if(consentPost)break;
      const u=new URL(p.url());if(u.origin!==mas){assert.notEqual(u.origin,issuer);break;}
      const password=p.locator('input[name=password]'),user=p.locator('input[name=username]');
      if(!submitted&&await user.isVisible()&&await password.isVisible()){
        await user.fill(id.user);await password.fill(id.password);assert.equal(new URL(p.url()).origin,mas);
        submitted=true;await password.press('Enter');
      }else if(!await password.isVisible()){
        const next=p.getByRole('button',{name:/^(Skip|Continue|Allow)$/}).first();
        if(await next.isVisible()&&await next.isEnabled()){
          try {await next.click({noWaitAfter:true,timeout:10000});}
          catch(e){if(!consentPost && e.name!=='TimeoutError')throw e;}
        }
      }
      await new Promise(r=>setTimeout(r,220));
    }
    assert(submitted && consentPost,'native login and real MAS consent required');
    return; // The caller also requires native Chats and an encrypted reply.
  }
  phase='tab-issuer';const p=tabs[0],id=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'phone-issuer')));
  assert.equal(id.user,require('./client.cjs').users['member-b']);const state={secret:id.secret,lastCode:id.last,password:id.password};p.setDefaultTimeout(12000);
  let approved=false,submitted=false;const end=Date.now()+90000;
  while(Date.now()<end&&!p.isClosed()){
    const u=new URL(p.url());
    if(u.origin===issuer){
      if(submitted&&await p.getByText('Invalid username or password.',{exact:true}).isVisible())throw Error('issuer refused phone login');
      if(await p.locator('#username').isVisible())submitted=true;
      await issuerStep(p,'member-b',id,state,chat);
    }else if(u.origin===mas){
      phase='tab-consent';const skip=p.getByRole('button',{name:'Skip',exact:true}),go=p.getByRole('button',{name:'Continue',exact:true}),allow=p.getByRole('button',{name:'Allow',exact:true});
      if(await skip.isVisible())await skip.click();
      else if(await allow.isVisible()){approved=true;await allow.click();}
      else if(await go.isVisible()){approved=true;await go.click();}
    }else if(approved)break;else throw Error('unexpected tab origin');
    await new Promise(r=>setTimeout(r,200));
  }
  // The caller checks the native activity and user-visible room, not CDP disconnection as success.
  if(!approved)throw Error('app authorization not observed');
}
run().then(()=>process.exit(0)).catch(e=>{
  console.error('Element X custom-tab step stopped:',phase,e.name,(e.stack||'').match(/custom-tab\.cjs:\d+/)?.[0]);
  process.exit(31+['tab-transport','tab-authority','tab-issuer','tab-consent'].indexOf(phase));
});

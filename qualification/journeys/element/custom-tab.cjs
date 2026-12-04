'use strict';
// Drive only the visible IdP/MAS forms in the stock app's own Android Chrome Custom Tab.
// Element X retains its OAuth session, redirect and device keys; no tokens are read or copied.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=require('../seafile/node_modules/playwright-core');
const {issuerStep,chat}=require('../seafile/browser.cjs');
const issuer='https://auth.p0.home.arpa',mas='https://matrix-auth.p0.home.arpa';
async function run(){
  const port=Number(process.argv[2]);assert.ok(Number.isInteger(port)&&port>0&&port<65536);
  const b=await chromium.connectOverCDP('http://127.0.0.1:'+port,{timeout:12000});
  const tabs=b.contexts().flatMap(c=>c.pages()).filter(p=>new URL(p.url()).origin===issuer);assert.equal(tabs.length,1);
  const p=tabs[0],id=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'phone-issuer')));
  assert.equal(id.user,'chatbob');const state={secret:id.secret,lastCode:id.last,password:id.password};p.setDefaultTimeout(12000);
  let approved=false,submitted=false;const end=Date.now()+90000;
  while(Date.now()<end&&!p.isClosed()){
    const u=new URL(p.url());
    if(u.origin===issuer){
      if(submitted&&await p.getByText('Invalid username or password.',{exact:true}).isVisible())throw Error('issuer refused phone login');
      if(await p.locator('#username').isVisible())submitted=true;
      await issuerStep(p,'member-b',id,state,chat);
    }else if(u.origin===mas){
      const skip=p.getByRole('button',{name:'Skip',exact:true}),go=p.getByRole('button',{name:'Continue',exact:true}),allow=p.getByRole('button',{name:'Allow',exact:true});
      if(await skip.isVisible())await skip.click();
      else if(await allow.isVisible()){approved=true;await allow.click();}
      else if(await go.isVisible()){approved=true;await go.click();}
    }else if(approved)break;else throw Error('unexpected tab origin');
    await new Promise(r=>setTimeout(r,200));
  }
  // The caller checks the native activity and user-visible room, not CDP disconnection as success.
  if(!approved)throw Error('app authorization not observed');
}
run().then(()=>process.exit(0)).catch(e=>{console.error('Element X custom-tab step stopped:',e.name,(e.stack||'').match(/custom-tab\.cjs:\d+/)?.[0]);process.exit(1)});

'use strict';
const assert=require('node:assert/strict');
const {home,issuer}=require('../../journey_core/routes.cjs');

// Home Assistant can either auto-select the only provider or render the same
// explicit choice as at entry. Never supply credentials or dismiss a denial.
async function selectSiteAccount(page){
  const u=new URL(page.url());
  assert.equal(u.origin,home);
  if(u.pathname!=='/auth/authorize')return false;
  const choice=page.getByText('Site account',{exact:true}).first();
  if(!await choice.isVisible())return false;
  await choice.click({timeout:4000});return true;
}

async function reprompt(context,dashboard,observe,mark){
  // The sign-out tab may still be redirecting. A new tab in the SAME context
  // retains all remaining cookies and local storage without interrupting it.
  const page=await context.newPage();page.setDefaultTimeout(16000);
  const witness=observe(page);
  mark('reopen-dashboard');
  await page.goto(home+dashboard,{waitUntil:'domcontentloaded'});
  let selected=false;
  for(let i=0;i<80;i++){
    const u=new URL(page.url());
    if(u.origin===issuer){
      mark('fresh-issuer-prompt');
      await page.locator('#username').waitFor({state:'visible'});
      assert.equal(new URL(page.url()).origin,issuer);
      const {s256,callbackStatus,passwordPosts,nativePassword}=witness();
      assert(s256&&!callbackStatus&&!passwordPosts&&!nativePassword,'unexpected reauthentication');
      return;
    }
    assert.equal(u.origin,home);
    mark('check-signed-out-dashboard');
    assert(!await page.getByText('Hall switch',{exact:true}).first().isVisible(),'dashboard still available');
    assert(!await page.locator('input[type=password]:visible').count(),'unexpected native prompt');
    if(!selected&&u.pathname==='/auth/authorize'){
      mark('choose-site-account');selected=await selectSiteAccount(page);
    }
    await page.waitForTimeout(200);
  }
  throw Error('no issuer navigation');
}
module.exports={reprompt,selectSiteAccount};

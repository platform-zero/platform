'use strict';
// One opt-in, app-selected checkpoint, never a trace, error-page grab or login recording.
const fs=require('node:fs');
const path=require('node:path');
const {issuer}=require('./routes.cjs');
function allowed(page,expected){
  const url=new URL(page.url());
  if(url.protocol!=='https:'||url.origin!==expected||url.username||url.password)return false;
  if(expected===issuer&&!/^\/realms\/p0v3\/account\/?$/.test(url.pathname))return false;
  return !/\/(login-actions|callback|authorize)(\/|$)/i.test(url.pathname)&&
    !/(?:^|[?#&])(code|access_token|id_token|session_state|state|token|key)=/i.test(url.search+url.hash);
}
async function capture(page,expected,prepare){
  if(process.env.PW_REVIEW_KIND!=='web')return;
  try{
    if(!allowed(page,expected))return;
    if(prepare)await prepare();
    const sensitive=page.locator('input[type=password]:visible,input[autocomplete=one-time-code]:visible,#kc-totp-secret-key:visible,#device-code:visible');
    if(await sensitive.count()||!allowed(page,expected))return;
    // Capture the rendered viewport only. Keep the bytes in the case's private
    // handoff until the outer runner associates them with this one client.
    const png=await page.screenshot({type:'png',timeout:8000,mask:[sensitive],caret:'hide'});
    if(!allowed(page,expected))return;
    fs.writeFileSync(path.join(process.env.PW_SITE,'review.png'),png,{mode:0o600,flag:'wx'});
  }catch{
    // The host reports a missing screenshot separately. Never repeat an action
    // to obtain a picture, or replace a client failure with an image error.
  }
}
module.exports=capture;

'use strict';
const assert=require('node:assert/strict');
const {createHmac,randomBytes}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const fs=require('node:fs'),path=require('node:path');
const {issuer,files}=require('./routes.cjs');
const pause=ms=>new Promise(r=>setTimeout(r,ms));
function credential(role,kind){
  assert(['owner','reader','outsider','subscriber','visitor','member-a','member-b','nonmember'].includes(role));
  assert(['native','issuer'].includes(kind));
  const m=/^login=([^\n]+)\ninitial-password=([a-f0-9]{64})\n$/.exec(fs.readFileSync(path.join(process.env.PW_SITE,`${role}-${kind}`),'utf8'));
  if(!m)throw Error('Invalid VM credential');
  return {user:m[1],password:m[2]};
}
function totp(secret){
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const chars=secret.toUpperCase().replace(/\s/g,'');assert(/^[A-Z2-7]+$/.test(chars));
  const bits=[...chars].map(c=>alphabet.indexOf(c).toString(2).padStart(5,'0')).join('');
  const key=Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2)));
  const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const digest=createHmac('sha256',key).update(counter).digest(),offset=digest.at(-1)&15;
  return String((digest.readUInt32BE(offset)&0x7fffffff)%1e6).padStart(6,'0');
}
function controls(page,androidDom){
  assert.equal(new URL(page.url()).origin,issuer);
  const visible=s=>page.locator(s).first().isVisible();
  const click=async ctl=>{
    if(!androidDom)return ctl.click();
    try{await ctl.evaluate(el=>el.click());}
    catch(e){if(!String(e).includes('Execution context was destroyed'))throw e;}
  };
  const submit=()=>click(page.locator('form').filter({has:page.locator('input:visible')}).locator('button[type=submit],input[type=submit]').first());
  return {visible,click,submit};
}
async function credentialsStep(page,user,password,state,{visible,submit}){
  if(await visible('#username')){
    await page.locator('#username').fill(user);
    if(await visible('#password'))await page.locator('#password').fill(password);
    await submit();
  }else if(await visible('input[name=otp]')){
    let code=totp(state.secret);
    while(state.lastCode===code){await pause(250);code=totp(state.secret);}
    state.lastCode=code;
    await page.locator('input[name=otp]').fill(code);await submit();
  }else return false;
  return true;
}
// An enrolled disposable user only. No role, initial password, inbox, consent,
// or other setup capability is passed to this path.
async function returningStep(page,user,state){
  assert(user&&state.password&&state.secret,'missing returning account');
  const ctl=controls(page,false);
  if(await ctl.visible('#password-new,#mode-manual,#kc-totp-secret-key,input[name=firstName],#kc-oauth')||
     await page.getByText(/verify your email|email verification|terms and conditions/i).first().isVisible())
    throw Error('unexpected first use');
  await credentialsStep(page,user,state.password,state,ctl);
}
async function issuerStep(page,role,id,enrolled,app,{androidDom=false}={}){
  const ctl=controls(page,androidDom),{visible,click,submit}=ctl;
  if(await credentialsStep(page,id.user,enrolled.password||id.password,enrolled,ctl))return;
  if(await visible('#password-new')){
    enrolled.password=randomBytes(32).toString('base64url')+'Ab1!';
    await page.locator('#password-new').fill(enrolled.password);await page.locator('#password-confirm').fill(enrolled.password);await submit();
  }else if(await visible('#mode-manual')){
    await click(page.locator('#mode-manual'));
  }else if(await visible('#kc-totp-secret-key')){
    enrolled.secret=await page.locator('#kc-totp-secret-key').innerText();enrolled.lastCode=totp(enrolled.secret);
    await page.locator('#totp').fill(enrolled.lastCode);
    if(await visible('#userLabel'))await page.locator('#userLabel').fill('Disposable Chromium');
    await submit();
  }else if(await page.getByText(/verify your email|email verification/i).first().isVisible()){
    const link=execFileSync('python3',[path.join(__dirname,'mail.py'),role],{encoding:'utf8',timeout:60000}).trim();
    assert.equal(new URL(link).origin,issuer);await page.goto(link);
  }else if(await page.getByRole('link',{name:/back to application|click here to proceed/i}).first().isVisible()){
    await page.getByRole('link',{name:/back to application|click here to proceed/i}).first().click();
  }else if(await visible('input[name=firstName]')){
    await page.locator('input[name=firstName]').fill(app===files?'Files':'Notify');await page.locator('input[name=lastName]').fill(role);await submit();
  }
}
module.exports={credential,issuerStep,returningStep};

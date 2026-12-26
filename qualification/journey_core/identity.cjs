'use strict';
const supervision=require('./progress.cjs');

const assert=require('node:assert/strict');
const {createHmac,randomBytes}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const fs=require('node:fs'),path=require('node:path');
const {issuer,files}=require('./routes.cjs');
const pause=ms=>new Promise(r=>setTimeout(r,ms));
const returningOwners=new WeakMap();
// A polling loop may see the previous document again after a submission.
// Fence before touching the form, including when a click or navigation throws.
// A new, deliberate sign-in uses a fresh Page, not a reset of this marker.
const attempts=new WeakMap();
function claim(page,action){
  const seen=attempts.get(page)??new Set();
  if(seen.has(action))throw Error('issuer action already submitted');
  seen.add(action);attempts.set(page,seen);
  supervision.event(11,1+['login','rotate','otp','manual','enroll','verify','continue','profile'].indexOf(action));
  // This is reached only after matching the issuer origin and a visible form.
  if(['login','rotate','otp'].includes(action))supervision.verified('issuer-'+action);
}
function credential(role,kind){
  assert(['owner','reader','outsider','subscriber','visitor','member-a','member-b','nonmember'].includes(role));
  assert(['native','issuer'].includes(kind));
  if(process.env.PW_WORKPLACE_OWNER==='return'&&role==='owner'&&kind==='issuer'){
    assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');
    const file=path.join(process.env.PW_SITE,'owner-issuer');
    const info=fs.lstatSync(file);
    assert(info.isFile()&&info.uid===process.getuid()&&!(info.mode&0o077)&&info.size<1024);
    const state=JSON.parse(fs.readFileSync(file,'utf8'));
    assert(state.password&&state.secret&&state.lastCode);
    // A previous independent browser may have consumed this TOTP window.
    state.lastCode=totp(state.secret);
    const id={user:'labowner'};
    returningOwners.set(id,state);
    return id;
  }
  const m=/^login=([^\n]+)\ninitial-password=([a-f0-9]{64})\n$/.exec(fs.readFileSync(path.join(process.env.PW_SITE,`${role}-${kind}`),'utf8'));
  if(!m)throw Error('Invalid VM credential');
  return {user:m[1],password:m[2]};
}
function totp(secret,now=Date.now()){
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const chars=secret.toUpperCase().replace(/\s/g,'');assert(/^[A-Z2-7]+$/.test(chars));
  const bits=[...chars].map(c=>alphabet.indexOf(c).toString(2).padStart(5,'0')).join('');
  const key=Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2)));
  const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(now/30000)));
  const digest=createHmac('sha256',key).update(counter).digest(),offset=digest.at(-1)&15;
  return String((digest.readUInt32BE(offset)&0x7fffffff)%1e6).padStart(6,'0');
}
// Wait before filling, never retry a submitted form. A slow browser can
// consume the rest of a slot between fill and click; fail closed then.
async function fillOtp(page,selector,state,{clock=Date.now,sleep=pause}={}){
  const start=clock();let previous=start;
  for(;;){
    const now=clock();
    assert(now>=previous&&now-start<35000,'unsafe OTP clock');
    previous=now;
    const until=now+30000-now%30000;
    const code=totp(state.secret,now);
    if(until-now>6000&&code!==state.lastCode){
      assert.equal(new URL(page.url()).origin,issuer);
      state.lastCode=code;
      await page.locator(selector).fill(code);
      const filled=clock();
      assert(filled>=now&&filled<until-2000,'OTP window closed');
      assert.equal(new URL(page.url()).origin,issuer);
      return;
    }
    await sleep(Math.min(until-now+25,1000));
  }
}
function controls(page,androidDom){
  assert.equal(new URL(page.url()).origin,issuer);
  const visible=s=>page.locator(s).first().isVisible();
  const click=async ctl=>{
    if(!androidDom)return ctl.click();
    try{await ctl.evaluate(el=>el.click());}
    catch(e){if(!String(e).includes('Execution context was destroyed'))throw e;}
  };
  const submit=async()=>{
    const button=page.locator('form').filter({has:page.locator('input:visible')}).locator('button[type=submit],input[type=submit]').first();
    if(androidDom)return click(button);
    // A click can resolve while the previous form is still visible. Do not
    // dispatch another issuer step until the original main frame commits.
    // This is a sequencing fence, not proof of authentication.
    const frame=page.mainFrame();
    assert.equal(new URL(page.url()).origin,issuer);
    await Promise.all([page.waitForEvent('framenavigated',f=>f===frame),click(button)]);
  };
  return {visible,click,submit};
}
async function credentialsStep(page,user,password,state,{visible,submit}){
  if(await visible('#username')){
    claim(page,'login');
    if(state.singleLogin){
      if(state.submitted)throw Error('returning login already submitted');
      state.submitted=true;
    }
    await page.locator('#username').fill(user);
    if(await visible('#password'))await page.locator('#password').fill(password);
    await submit();
  }else if(await visible('input[name=otp]')){
    claim(page,'otp');
    if(state.singleLogin){
      if(state.otpSubmitted)throw Error('returning OTP already submitted');
      state.otpSubmitted=true;
    }
    await fillOtp(page,'input[name=otp]',state);
    await submit();
  }else return false;
  return true;
}
// An enrolled disposable user only. No role, initial password, inbox, consent,
// or other setup capability is passed to this path.
async function returningStep(page,user,state,{androidDom=false}={}){
  assert(user&&state.password&&state.secret,'missing returning account');
  const ctl=controls(page,androidDom);
  if(await ctl.visible('#password-new,#mode-manual,#kc-totp-secret-key,input[name=firstName],#kc-oauth')||
     await page.getByText(/verify your email|email verification|terms and conditions/i).first().isVisible())
    throw Error('unexpected first use');
  await credentialsStep(page,user,state.password,state,ctl);
}
async function issuerStep(page,role,id,enrolled,app,options={}){
  try{return await advance(page,role,id,enrolled,app,options);}
  catch(error){
    // Return only a fixed failure category. No browser exception, selector,
    // URL, action token or credential may leave this client.
    if(process.env.PW_FULL_FAILURE_STEP&&process.env.PW_SITE){
      const action=[...(attempts.get(page)??[])].at(-1)??'entry';
      const reason=error.name==='TimeoutError'?'timeout':error.message==='issuer action already submitted'?'duplicate':
        ['OTP window closed','unsafe OTP clock'].includes(error.message)?'clock':'error';
      try{fs.writeFileSync(path.join(process.env.PW_SITE,'issuer-failure'),`${action} ${reason}\n`,{mode:0o600,flag:'wx'});}catch{}
    }
    throw error;
  }
}
async function advance(page,role,id,enrolled,app,{androidDom=false}={}){
  if(returningOwners.has(id)){
    assert(role==='owner'&&!androidDom&&['home','jellyfin','social'].some(host=>app===`https://${host}.p0.home.arpa`));
    const state=returningOwners.get(id);
    state.singleLogin=true;
    return returningStep(page,id.user,state);
  }
  const ctl=controls(page,androidDom),{visible,click,submit}=ctl;
  if(await credentialsStep(page,id.user,enrolled.password||id.password,enrolled,ctl))return;
  if(await visible('#password-new')){
    claim(page,'rotate');
    enrolled.password=randomBytes(32).toString('base64url')+'Ab1!';
    await page.locator('#password-new').fill(enrolled.password);await page.locator('#password-confirm').fill(enrolled.password);await submit();
  }else if(await visible('#mode-manual')){
    claim(page,'manual');
    await click(page.locator('#mode-manual'));
  }else if(await visible('#kc-totp-secret-key')){
    claim(page,'enroll');
    enrolled.secret=await page.locator('#kc-totp-secret-key').innerText();
    if(await visible('#userLabel'))await page.locator('#userLabel').fill('Disposable Chromium');
    await fillOtp(page,'#totp',enrolled);
    await submit();
  }else if(await page.getByText(/verify your email|email verification/i).first().isVisible()){
    claim(page,'verify');
    const link=execFileSync('python3',[path.join(__dirname,'mail.py'),role],{encoding:'utf8',timeout:supervision.limit(60000)}).trim();
    assert.equal(new URL(link).origin,issuer);await page.goto(link);
  }else if(await page.getByRole('link',{name:/back to application|click here to proceed/i}).first().isVisible()){
    claim(page,'continue');
    await page.getByRole('link',{name:/back to application|click here to proceed/i}).first().click();
  }else if(await visible('input[name=firstName]')){
    claim(page,'profile');
    await page.locator('input[name=firstName]').fill(app===files?'Files':'Notify');await page.locator('input[name=lastName]').fill(role);await submit();
  }
}
module.exports={credential,issuerStep,returningStep};

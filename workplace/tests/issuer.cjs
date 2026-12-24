'use strict';
// Browser for the disposable local issuer only. No login captures or traces.
const crypto=require('node:crypto');
const fs=require('node:fs');
const issuer='https://localhost:18443';
const callback='http://127.0.0.1:17842/workplace/callback';
const period=30000;
function otp(secret,slot){
  const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(slot));
  const h=crypto.createHmac('sha1',Buffer.from(secret)).update(counter).digest();
  return String((h.readUInt32BE(h[19]&15)&0x7fffffff)%1000000).padStart(6,'0');
}
async function challenge(page,input,now=Date.now,sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms))){
  const field=page.locator('input[name=otp]');
  await field.waitFor();
  const last=input.after;
  const started=now();
  if(!Number.isSafeInteger(last)||last<0||last>Math.floor(started/period))throw Error('clock');
  // Wait BEFORE filling anything. Never resubmit an OTP, even after an
  // ambiguous click. Reauthentication must not reuse a prior login window.
  const end=Math.max(last+1,Math.floor((started+6000)/period))*period;
  if(end>started)await sleep(end-started+100);
  const sample=now(), slot=Math.floor(sample/period);
  if(slot<=last||sample<started||sample%period>=period-6000)throw Error('clock');
  if(new URL(page.url()).origin!==issuer)throw Error('origin');
  await field.fill(otp(input.secret,slot));
  const ready=now();
  if(ready<sample||ready>=(slot+1)*period-2000||new URL(page.url()).origin!==issuer)throw Error('stale');
  await page.locator('form').filter({has:field}).locator('input[type=submit],button[type=submit]').first().click();
}
async function main(){
  const {chromium}=require('../../qualification/node_modules/playwright-core');
  const input=JSON.parse(fs.readFileSync(0,'utf8'));
  if(new URL(input.url).origin!==issuer)throw Error('issuer');
  let stage=40;
  const browser=await chromium.launch({executablePath:'/usr/bin/chromium',headless:true,chromiumSandbox:true,
    args:['--no-proxy-server','--disable-quic']});
  try{
    const page=await browser.newPage({acceptDownloads:false,serviceWorkers:'block'});
    page.setDefaultTimeout(15000);
    stage=41;await page.goto(input.url);
    if(new URL(page.url()).origin!==issuer)throw Error('origin');
    const password=page.locator('input[name=password]');
    await page.locator('input[name=username]').fill(input.user);
    await password.fill(input.password);
    await page.locator('form').filter({has:password}).locator('input[type=submit],button[type=submit]').first().click();
    stage=42;await challenge(page,input);
    stage=43;
    await page.waitForURL(url=>url.origin+url.pathname===callback);
    await page.getByText('Continue in your terminal.',{exact:true}).waitFor();
  }catch{process.exitCode=stage;}
  finally{await browser.close();}
}
module.exports={challenge};
if(require.main===module)main().catch(()=>{process.exitCode=40;});

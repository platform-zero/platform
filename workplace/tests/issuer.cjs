'use strict';
// Browser for the disposable local issuer only. No login captures or traces.
const {chromium}=require('../../qualification/journeys/seafile/node_modules/playwright-core');
const crypto=require('node:crypto');
const fs=require('node:fs');
function otp(secret){
  const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const h=crypto.createHmac('sha1',Buffer.from(secret)).update(counter).digest();
  return String((h.readUInt32BE(h[19]&15)&0x7fffffff)%1000000).padStart(6,'0');
}
async function main(){
  const input=JSON.parse(fs.readFileSync(0,'utf8'));
  const issuer='https://localhost:18443';
  if(new URL(input.url).origin!==issuer)throw Error('issuer');
  let stage='start';
  const browser=await chromium.launch({executablePath:'/usr/bin/chromium',headless:true});
  try{
    const page=await browser.newPage({acceptDownloads:false,serviceWorkers:'block'});
    page.setDefaultTimeout(15000);
    stage='login';await page.goto(input.url);
    if(new URL(page.url()).origin!==issuer)throw Error('origin');
    await page.locator('input[name=username]').fill(input.user);
    await page.locator('input[name=password]').fill(input.password);
    const submit=page.locator('input[type=submit],button[type=submit]').first();
    await submit.click();
    stage='otp';await page.locator('input[name=otp]').waitFor();
    if(new URL(page.url()).origin!==issuer)throw Error('origin');
    await page.locator('input[name=otp]').fill(otp(input.secret));
    await submit.click();
    stage='return';await page.getByText('Continue in your terminal.').waitFor();
  }catch{process.stderr.write(`private issuer failed: ${stage}\n`);process.exitCode=1;}
  finally{await browser.close();}
}
main().catch(()=>{process.exitCode=1;});

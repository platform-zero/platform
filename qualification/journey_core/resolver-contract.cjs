'use strict';
// An independent control, not an application driver. No resolver rules, mock
// responses, intercepted requests, insecure pages or user data from a site.
const assert=require('node:assert/strict');
const https=require('node:https');
const {readFileSync}=require('node:fs');
const {once}=require('node:events');
const {chromium}=require(require.resolve('playwright-core',{paths:[__dirname+'/../journeys/seafile']}));
const {origin}=require('./routes.cjs');
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'isolated-test');
  assert.deepEqual(Object.keys(require('node:os').networkInterfaces()).sort(),['lo','private0']);
  const s=https.createServer({cert:readFileSync('server.pem'),key:readFileSync('server.key')},(req,res)=>{
    res.writeHead(200,{'content-type':'text/html'});res.end('<title>isolated resolver</title>');
  });
  s.listen(0,'192.0.2.7');await once(s,'listening');let browser;
  try{
    browser=await chromium.launch({executablePath:'/usr/bin/chromium',chromiumSandbox:true,args:['--no-proxy-server']});
    const page=await browser.newPage();page.setDefaultTimeout(8000);
    const port=':'+s.address().port;
    const reply=await page.goto(origin('files')+port);
    assert.equal(reply.status(),200);assert.equal((await reply.serverAddr()).ipAddress,'192.0.2.7');
    assert.equal(await page.title(),'isolated resolver');
    assert(await page.evaluate(()=>window.isSecureContext));
    await assert.rejects(page.goto(origin('office')+port),/ERR_CERT_COMMON_NAME_INVALID/);
    console.log('Isolated DNS + Chromium TLS: expected origin accepted, wrong SAN refused');
  }finally{await browser?.close();s.close();}
}
main().catch(e=>{console.error(e);process.exitCode=1;});

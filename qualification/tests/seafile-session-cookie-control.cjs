'use strict';
// Compare only the actual shared browser boundary with normal Chromium on a
// synthetic HTTPS fixture. No original issuer, mail, session or token.
const assert=require('node:assert/strict'),https=require('node:https');
const {launch,fresh}=require('../runners/guest_multi_origin.cjs');
const {tlsFixture,verifyFixture}=require('./loopback-fixture-tls.cjs');
const host='issuer-fixture.p0.home.arpa', origin='https://'+host;
const realm='/realms/test-realm/', begin=realm+'challenge', next=realm+'mail-return', outside='/unrelated';
const cookie='fixture-session=synthetic',attributes=`${cookie}; Path=${realm}; Secure; HttpOnly; SameSite=None`;
(async()=>{
  const cert=tlsFixture(host), observed=[];let browser;
  const server=https.createServer(cert,(q,r)=>{
    if(q.method!=='GET'||q.headers.host!==host||q.socket.servername!==host||![begin,next,outside].includes(q.url)){
      r.writeHead(404).end();return;
    }
    observed.push([q.url,q.headers.cookie===cookie]);
    const headers={'Content-Type':'text/html','Cache-Control':'no-store'};
    if(q.url===begin) headers['Set-Cookie']=attributes;
    r.writeHead(200,headers).end('<title>Loopback session fixture</title>');
  });
  try {
    await new Promise((ok,no)=>server.once('error',no).listen(443,'127.0.0.1',ok));
    await verifyFixture(host,443,cert);
    browser=await launch(process.argv[2],process.argv[3],[origin]);
    async function visit(page,ctx) {
      assert.deepEqual(await ctx.cookies(),[]);
      assert.equal((await page.goto(origin+begin,{timeout:7000})).status(),200);
      const entries=await ctx.cookies(origin+next);
      assert.equal(entries.length,1);
      const [c]=entries;
      checkCookie(c);
      assert.equal(await page.evaluate(()=>document.cookie),'');
      assert.equal((await page.goto(origin+next,{timeout:7000})).status(),200);
      assert.equal((await page.goto(origin+outside,{timeout:7000})).status(),200);
    }
    function checkCookie(c) {
      assert.ok(c.domain===host&&c.path===realm&&c.httpOnly&&c.secure&&c.sameSite==='None'&&c.name+'='+c.value===cookie);
    }
    const bare=await browser.newContext({ignoreHTTPSErrors:false,serviceWorkers:'block'});
    try {await visit(await bare.newPage(),bare);}finally{await bare.close();}
    assert.deepEqual(observed.splice(0),[[begin,false],[next,true],[outside,false]]);
    const choices=new Set([begin,next,outside]);
    await fresh(browser,[origin],origin,(u,m,t,main)=>m==='GET'&&t==='Document'&&main&&u.origin===origin&&!u.search&&
      choices.delete(u.pathname),visit);
    assert.equal(choices.size,0);
    assert.deepEqual(observed,[[begin,false],[next,true],[outside,false]]);
    console.log('PASS: synthetic realm cookie retained by guarded same-context TLS GET and absent outside its path');
  }finally{if(browser)await browser.close();await new Promise(ok=>server.close(()=>ok()));}
})().catch(()=>{console.error('Synthetic session-cookie comparison refused; no compatibility claim.');process.exitCode=1;});

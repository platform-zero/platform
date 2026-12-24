'use strict';
const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');

// Android Custom Tabs do not reliably publish Security.visibleSecurityStateChanged.
// Check the committed document and an uncached, credential-free TLS response
// on the exact same tab and origin. Never reload an authorization URL.
async function secureTab(page,expected,mark=()=>{}){
  mark('tls-origin');
  const target=new URL(expected);
  assert.equal(target.protocol,'https:');
  assert.equal(new URL(page.url()).origin,target.origin);
  const url=new URL('/favicon.ico',target);
  url.searchParams.set('ca',randomUUID());
  mark('tls-attach');
  const session=await page.context().newCDPSession(page);
  try{
    await session.send('Network.enable');
    const replies=[];
    session.on('Network.responseReceived',({response})=>{
      if(response.url===url.href)replies.push(response);
    });
    mark('tls-context');
    const status=await page.evaluate(async probe=>{
      if(!window.isSecureContext||location.origin!==new URL(probe).origin||navigator.serviceWorker?.controller)return 0;
      const reply=await fetch(probe,{method:'HEAD',mode:'same-origin',credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000)});
      return reply.url===probe&&!reply.redirected?reply.status:0;
    },url.href);
    assert(Number.isInteger(status)&&status>=200&&status<500);
    mark('tls-event');
    await session.send('Page.getFrameTree').then(({frameTree:{frame}})=>{
      assert.equal(frame.securityOrigin,target.origin);
      assert(!frame.unreachableUrl&&frame.secureContextType==='Secure');
    });
    assert.equal(replies.length,1);
    const [response]=replies;
    mark('tls-state');
    assert.equal(response.status,status);
    assert(!response.fromDiskCache&&!response.fromServiceWorker&&!response.fromPrefetchCache);
    assert.equal(response.securityState,'secure');
    mark('tls-protocol');
    const tls=response.securityDetails;
    assert(tls&&/^TLS 1\.[23]$/.test(tls.protocol));
    mark('tls-certificate');
    assert(tls.sanList.includes(target.hostname));
    assert.equal(new URL(page.url()).origin,target.origin);
  }finally{await session.detach();}
}
module.exports={secureTab};

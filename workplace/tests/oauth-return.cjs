'use strict';
const assert=require('node:assert/strict');
const http=require('node:http');
const {once}=require('node:events');
const path=require('node:path');
const {networkArgs,hostsFor}=require('../../qualification/journey_core/browser.cjs');
const {chromium}=require(require.resolve('playwright-core',{paths:[path.join(__dirname,'../../qualification/journeys/seafile')]}));

// Only this authorization browser may reach the exact ephemeral loopback callback.
module.exports=async function callback(origin,issuer,state){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');
  assert.match(state,/^[a-zA-Z0-9_-]{32,128}$/);
  let code,redirect_uri;
  const listener=http.createServer((req,res)=>{
    const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Type':'text/plain'};
    function refuse(){res.writeHead(400,headers);res.end('Invalid return.');}
    let u;
    try{u=new URL(req.url,redirect_uri);}catch{return refuse();}
    const q=u.searchParams;
    if(code||req.method!=='GET'||u.origin+u.pathname!==redirect_uri||req.headers.host!==u.host||
       q.getAll('state').length!==1||q.get('state')!==state||q.has('error')||
       q.getAll('code').length!==1||!q.get('code')||q.getAll('iss').length>1||
       (q.has('iss')&&q.get('iss')!==issuer))return refuse();
    code=q.get('code');res.writeHead(200,headers);
    res.end('Return to the terminal.');
  });
  listener.listen(0,'127.0.0.1');await once(listener,'listening');
  try{
    redirect_uri=`http://127.0.0.1:${listener.address().port}/return`;
    const loopback=new URL(redirect_uri).host;
    const args=networkArgs(hostsFor(origin)).map(a=>a.replace('MAP * ~NOTFOUND',`MAP ${loopback} ${loopback},MAP * ~NOTFOUND`));
    const browser=await chromium.launch({executablePath:'/usr/bin/chromium',chromiumSandbox:true,args});
    return {browser,redirect_uri,get code(){return code;},async close(){listener.close();await browser.close();}};
  }catch(e){listener.close();throw e;}
};

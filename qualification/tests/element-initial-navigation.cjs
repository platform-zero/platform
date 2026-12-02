'use strict';
// One configured synthetic first navigation only. No app, media or site custody.
const assert=require('node:assert/strict'), crypto=require('node:crypto'), fs=require('node:fs');
const https=require('node:https'),tls=require('node:tls'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const {chromium}=require(process.argv[2]);
const mode=process.argv[4],name='entry.p0-fixture.test';
const listen=s=>new Promise((ok,no)=>s.once('error',no).listen(0,'127.0.0.1',()=>ok(s.address().port)));
const close=s=>new Promise(ok=>s.close(()=>ok()));
const make=(bin,args)=>execFileSync(bin,args,{stdio:'ignore',timeout:8000});

function tlsFixture() {
  const dir=fs.mkdtempSync('/tmp/p0-entry.');
  const file=n=>path.join(dir,n);
  fs.writeFileSync(file('extensions'),`[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:${name}\n`);
  make('/usr/bin/openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-days','1',
    '-subj','/CN=isolated fixture authority','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign',
    '-keyout',file('ca.key'),'-out',file('ca.pem')]);
  make('/usr/bin/openssl',['req','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-subj','/CN='+name,
    '-keyout',file('leaf.key'),'-out',file('leaf.csr')]);
  make('/usr/bin/openssl',['x509','-req','-in',file('leaf.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),'-set_serial','2',
    '-days','1','-extfile',file('extensions'),'-extensions','leaf','-out',file('leaf.pem')]);
  if(mode!=='entry-untrusted') {
    const db=path.join(process.env.HOME,'.pki','nssdb');
    fs.mkdirSync(db,{mode:0o700,recursive:true});
    make('/usr/bin/certutil',['-N','-d','sql:'+db,'--empty-password']);
    make('/usr/bin/certutil',['-A','-d','sql:'+db,'-n','isolated fixture CA','-t','C,,','-i',file('ca.pem')]);
  }
  const ca=fs.readFileSync(file('ca.pem')), cert=fs.readFileSync(file('leaf.pem')), key=fs.readFileSync(file('leaf.key'));
  fs.rmSync(dir,{recursive:true});
  return {ca,cert,key};
}

function verifyFixture(port,fixture) {
  const pin=new crypto.X509Certificate(fixture.cert).fingerprint256;
  return new Promise((resolve,reject)=>{
    const sock=tls.connect({host:'127.0.0.1',port,servername:name,ca:fixture.ca,rejectUnauthorized:true});
    sock.once('error',reject);
    sock.setTimeout(4000,()=>sock.destroy(Error('TLS check timed out')));
    sock.once('secureConnect',()=>{
      const cert=sock.getPeerX509Certificate();
      if(!sock.authorized || cert?.checkHost(name,{subject:'never'})!==name || cert?.fingerprint256!==pin) {
        sock.destroy(Error('TLS check refused'));return;
      }
      sock.end();resolve();
    });
  });
}

(async()=>{
  const fixture=tlsFixture();let browser,arrivals=0,accepted=0,denied=0;
  const server=https.createServer(fixture,(req,res)=>{
    arrivals++;
    if(req.url!=='/configured'||req.method!=='GET'){res.writeHead(404).end();return;}
    if(mode==='entry-redirect'){res.writeHead(302,{Location:'/unconfigured'}).end();return;}
    res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store'}).end('<title>Isolated fixture</title>');
  });
  try {
    const port=await listen(server), url=`https://${name}:${port}/configured`;
    await verifyFixture(port,fixture);
    browser=await chromium.launch({executablePath:process.argv[3],headless:true,chromiumSandbox:true,
      args:['--no-proxy-server','--disable-quic',`--host-resolver-rules=MAP ${name} 127.0.0.1,MAP * ~NOTFOUND`]});
    const ctx=await browser.newContext({ignoreHTTPSErrors:false,serviceWorkers:'block',acceptDownloads:false});
    await ctx.routeWebSocket('**/*',s=>s.close());
    assert.equal(ctx.pages().length,0);assert.deepEqual(await ctx.cookies(),[]);
    const page=await ctx.newPage(),cdp=await ctx.newCDPSession(page);
    await cdp.send('Page.enable');await cdp.send('Network.enable');
    const frame=(await cdp.send('Page.getFrameTree')).frameTree.frame;
    assert.equal(frame.url,'about:blank');assert.ok(frame.loaderId);
    let latest=frame, spent=false, broken=false;
    const network=[],pending=[];
    cdp.on('Page.frameNavigated',e=>{if(e.frame.id===frame.id)latest=e.frame;});
    cdp.on('Page.navigatedWithinDocument',e=>{if(e.frameId===frame.id)spent=true;});
    cdp.on('Page.frameDetached',e=>{if(e.frameId===frame.id)spent=true;});
    async function refuse(e) {
      denied++;
      try {await cdp.send('Fetch.failRequest',{requestId:e.requestId,errorReason:'BlockedByClient'});}catch {broken=true;}
    }
    async function inspect() {
      const e=pending[0];if(!e||broken)return;
      const deny=()=>{pending.shift();spent=true;return refuse(e);};
      if(spent||latest!==frame||e.frameId!==frame.id||e.resourceType!=='Document'||e.request.method!=='GET'||e.request.url!==url||
          e.request.hasPostData===true||e.request.postData!==undefined||Object.keys(e.request.headers).some(k=>/^(authorization|cookie|proxy-authorization)$/i.test(k))||
          !e.networkId||e.redirectedRequestId!==undefined||e.responseStatusCode!==undefined||e.responseErrorReason!==undefined)return deny();
      const rows=network.filter(n=>n.requestId===e.networkId);
      if(!rows.length)return;
      const n=rows[0];
      if(rows.length!==1||n.frameId!==frame.id||n.type!=='Document'||!n.loaderId||n.loaderId===frame.loaderId||
          n.redirectResponse!==undefined||n.request.url!==url||n.request.method!=='GET'||arrivals!==0)return deny();
      pending.shift();spent=true;accepted++;
      try {await cdp.send('Fetch.continueRequest',{requestId:e.requestId});}catch {broken=true;}
    }
    cdp.on('Network.requestWillBeSent',n=>{if(n.frameId===frame.id&&network.length<8){network.push(n);void inspect();}});
    cdp.on('Fetch.requestPaused',e=>{pending.push(e);void inspect();});
    await cdp.send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
    const navigate=dest=>page.goto(dest,{timeout:7000});
    if(mode==='entry-untrusted') {
      await assert.rejects(navigate(url),/ERR_CERT_AUTHORITY_INVALID/);
      assert.equal(arrivals,0);assert.equal(accepted,1);
    } else if(mode==='entry-deny') {
      await assert.rejects(navigate(url.replace('/configured','/unconfigured')),/ERR_BLOCKED_BY_CLIENT/);
      await assert.rejects(navigate(url),/ERR_BLOCKED_BY_CLIENT/);
      assert.equal(arrivals,0);assert.equal(accepted,0);assert.equal(denied,2);
    } else if(mode==='entry-redirect') {
      await assert.rejects(navigate(url),/ERR_BLOCKED_BY_CLIENT/);
      assert.equal(arrivals,1);assert.equal(accepted,1);assert.equal(denied,1);
      assert.notEqual(latest.url,url);
    } else {
      const response=await navigate(url);
      assert.equal(response.status(),200);assert.equal(await page.title(),'Isolated fixture');
      assert.equal(latest.url,url);assert.notEqual(latest.loaderId,frame.loaderId);
      await assert.rejects(navigate(url),/ERR_BLOCKED_BY_CLIENT/);
      assert.equal(arrivals,1);assert.equal(accepted,1);assert.equal(denied,1);
    }
    assert.equal(broken,false);
    console.log({ 'entry-tls':'PASS: one paired empty-context TLS navigation; replay refused',
      'entry-deny':'PASS: unconfigured initial TLS destination and later use both refused before receipt',
      'entry-redirect':'PASS: first navigation permit did not forward the unconfigured HTTPS redirect',
      'entry-untrusted':'PASS: exact configured navigation without the synthetic CA failed TLS before HTTP' }[mode]);
  }finally{if(browser)await browser.close();await close(server);}
})().catch(()=>{console.error('Synthetic initial navigation control refused; no compatibility claim.');process.exitCode=1;});

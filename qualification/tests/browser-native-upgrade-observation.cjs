'use strict';
// A normal synthetic same-origin WebSocket, in a sandboxed loopback-only browser.
// Never call this with an application URL. No messages, grants or app I/O.
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const http = require('node:http');
const {chromium} = require(process.argv[2]);

(async () => {
  let browser, accepts = 0, pauses = 0;
  const sockets = new Set();
  const httpd = http.createServer((_,r) => r.writeHead(200,{'Content-Type':'text/html'}).end('<title>Loopback fixture</title>'));
  try {
    await new Promise((resolve,reject)=>httpd.once('error',reject).listen(0,'127.0.0.1',resolve));
    const authority = '127.0.0.1:'+httpd.address().port;
    const origin = 'http://'+authority, endpoint = 'ws://'+authority+'/fixture';
    httpd.on('upgrade',(q,s) => {
      if (q.url!=='/fixture' || q.headers.origin!==origin || q.headers.host!==authority ||
          typeof q.headers['sec-websocket-key']!=='string') {s.destroy(); return;}
      sockets.add(s); s.on('close',()=>sockets.delete(s)); s.on('error',()=>s.destroy());
      const accept=createHash('sha1').update(q.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
      accepts++;
      s.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');
    });
    browser = await chromium.launch({executablePath:process.argv[3],headless:true,chromiumSandbox:true,
      args:['--no-proxy-server','--disable-quic']});
    const context=await browser.newContext({serviceWorkers:'block'});
    const page=await context.newPage(); page.setDefaultNavigationTimeout(8000);
    await page.goto(origin);
    const cdp=await context.newCDPSession(page);
    const creates=new Set(), notices=new Map();
    cdp.on('Network.webSocketCreated',e=>{if(e.url===endpoint)creates.add(e.requestId);});
    cdp.on('Network.webSocketWillSendHandshakeRequest',e=>{
      notices.set(e.requestId,Object.entries(e.request.headers).some(([k,v])=>k.toLowerCase()==='origin'&&v===origin));
    });
    cdp.on('Fetch.requestPaused',e=>{
      if(e.request.url===endpoint)pauses++;
      // The fixture generates no further HTTP operations. If Fetch does see the
      // upgrade, block it: this control never admits an intercepted upgrade.
      void cdp.send('Fetch.failRequest',{requestId:e.requestId,errorReason:'BlockedByClient'}).catch(()=>{});
    });
    await cdp.send('Network.enable');
    await cdp.send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
    const opened=await page.evaluate(url=>new Promise(resolve=>{
      const ws=new WebSocket(url);
      const t=setTimeout(()=>{ws.close();resolve(false);},3000);
      ws.onopen=()=>{clearTimeout(t);resolve(true);ws.close();};
      ws.onerror=()=>{clearTimeout(t);resolve(false);};
    }),endpoint);
    assert.equal(creates.size,1);
    if(pauses){
      assert.equal(opened,false);assert.equal(accepts,0);
      console.log('Observed a Fetch pause and refused the synthetic upgrade before acceptance.');
    } else {
      assert.equal(opened,true);assert.equal(accepts,1);
      assert.equal(notices.get([...creates][0]),true);
      console.log('Synthetic native upgrade reached loopback with Origin; Network observed it but Fetch did not pause it.');
    }
  } finally {
    if(browser)await browser.close();
    for(const s of sockets)s.destroy();
    await new Promise(ok=>httpd.close(()=>ok()));
  }
})().catch(()=>{console.error('Synthetic upgrade control refused; no compatibility claim.');process.exitCode=1;});

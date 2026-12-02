'use strict';
// Synthetic original-person login and read-only self inspection. No product,
// VM, operator credentials, write grant, receipt or external destination.
const https=require('node:https'), assert=require('node:assert/strict');
const {launch,fresh}=require('../runners/guest_multi_origin.cjs');
const c=require('../runners/guest_sogo_contract.cjs');
const {login}=require('../runners/guest_sogo_phase.cjs');
const {tlsFixture,verifyFixture}=require('./loopback-fixture-tls.cjs');
const host=new URL(c.origin).hostname;
(async()=>{
  const cert=tlsFixture(host);let browser,stage='fixture';
  const password='a'.repeat(64),actor=c.people.outsider,base=c.home('outsider');
  let form=0,folders=0;const props=[];
  const davAuth='Basic '+Buffer.from(actor+':'+password).toString('base64');
  const server=https.createServer(cert,async(q,r)=>{
    const html=t=>r.writeHead(200,{'Content-Type':'text/html'}).end(t);
    const json=d=>r.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify(d));
    const refuse=()=>r.writeHead(400).end();
    if(q.headers.host!==host || q.socket.servername!==host)return refuse();
    const own=[c.collection('event','outsider'),c.collection('contact','outsider')];
    if(q.headers.authorization && !own.includes(q.url))return refuse();
    if(q.method==='GET' && q.url==='/')return r.writeHead(302,{Location:'/SOGo/'}).end();
    if(q.method==='GET' && q.url==='/SOGo/')return html(`<form><input type=text><input type=password><button type=submit>Log in</button></form><script>document.querySelector('form').onsubmit=e=>{e.preventDefault();const [user,pass]=e.target.elements;const x=new XMLHttpRequest();x.open('POST','/SOGo/connect');x.setRequestHeader('Content-Type','application/json');x.onload=()=>{if(x.status===200)location.assign('${base}Calendar/view')};x.send(JSON.stringify({userName:user.value,password:pass.value}));};</script>`);
    if(q.method==='POST' && q.url==='/SOGo/connect') {
      let text='';for await(const b of q)text+=b;
      if(++form!==1 || q.headers.cookie || text!==JSON.stringify({userName:actor,password}))return refuse();
      return r.writeHead(200,{'Content-Type':'application/json','Set-Cookie':'0xHIGHFLYxSOGo=fixture; Path=/SOGo/; Secure; HttpOnly'}).end('{}');
    }
    if(q.headers.cookie!=='0xHIGHFLYxSOGo=fixture')return refuse();
    if(q.method==='GET' && q.url===base+'Calendar/view')return html('<h1>Calendar</h1>');
    if(q.method==='GET' && q.url===base+'Mail/view')return html(`<main></main><script>const x=new XMLHttpRequest();x.open('POST','${base}Mail/0/folderDrafts/view');x.onload=()=>{if(x.status===200)document.querySelector('main').textContent='Drafts'};x.send('{}');</script>`);
    if(q.method==='POST' && q.url===base+'Mail/0/folderDrafts/view' && ++folders===1)return json({threaded:0,uids:[]});
    if(q.method==='PROPFIND' && own.includes(q.url) && q.headers.authorization===davAuth && q.headers.depth==='0'){
      props.push(q.url);return r.writeHead(207,{'Content-Type':'application/xml'}).end(`<D:multistatus xmlns:D="DAV:"><D:response><D:href>${q.url}</D:href><D:propstat><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`);
    }
    return refuse();
  });
  try {
    await new Promise((ok,no)=>server.once('error',no).listen(443,'127.0.0.1',ok));await verifyFixture(host,443,cert);
    browser=await launch(process.argv[2],process.argv[3],[c.origin]);stage='original-login';const gate=c.gate('outsider','reboot');
    await fresh(browser,[c.origin],null,gate.browserPolicy.bind(gate),async(page,ctx)=>{
      assert.deepEqual(await login(page,ctx,gate,'outsider',password),[]);gate.done();
    },{sogoDav:(u,m)=>gate.davCredential(u,m)?davAuth:null});
    assert.equal(form,1);assert.equal(folders,1);assert.deepEqual(props,[c.collection('event','outsider'),c.collection('contact','outsider')]);
    console.log('PASS: Chromium original-person login, visible Drafts and both authenticated depth-zero self reads (fixture only)');
  } catch(_){throw Error(stage);} finally {if(browser)await browser.close();await new Promise(ok=>server.close(ok));}
})().catch(e=>{console.error('SOGo Chromium fixture stopped:',e.message==='original-login'?'original-login':'fixture');process.exitCode=1;});

'use strict';
// Synthetic stock navigation mechanics in loopback-only Chromium. The production
// form reader, request gate and response observer are used; not appliance evidence.
const assert=require('node:assert/strict'), https=require('node:https');
const {launch,fresh}=require('../runners/guest_multi_origin.cjs');
const C=require('../runners/guest_forgejo_contract.cjs'), ui=require('../runners/guest_forgejo_ui.cjs');
const {tlsFixture,verifyFixture}=require('./loopback-fixture-tls.cjs');
const host=new URL(C.origin).hostname, rec=C.record('0'.repeat(32)), base=C.repo(rec);
const path=base+'/issues/new', issue=base+'/issues/7', comment=issue+'/comments', dest='/-/fetch-redirect';
const submit=`<script>document.querySelector('form').onsubmit=async e=>{e.preventDefault();const f=e.target;const {redirect}=await (await fetch(f.action,{method:'POST',body:new FormData(f)})).json();const next=document.createElement('form'),input=document.createElement('input');next.method='post';next.action='/-/fetch-redirect';input.name='redirect';input.value=redirect;next.append(input);document.body.append(next);next.submit();}</script>`;
let stage='fixture';
(async()=>{
  const cert=tlsFixture(host), writes=[], spent=[];let browser;
  const server=https.createServer(cert,async(q,r)=>{
    if(q.headers.host!==host || q.socket.servername!==host) {r.writeHead(404).end();return;}
    const html=s=>r.writeHead(200,{'Content-Type':'text/html'}).end(s);
    if(q.method==='GET') {
      if(q.url==='/repo/create')return html('<form method=post action="/repo/create"><div class="owner dropdown"><input type=hidden name=uid value=1><span class=text>fjowner</span></div><input name=repo_name><input name=private type=checkbox><button>Create Repository</button></form>');
      if(q.url===base+'/settings')return html('<input name=private type=checkbox checked>');
      if(q.url===base)return html('<h1>Fixture</h1>');
      if(q.url===path)return html(`<form class="form-fetch-action" method=post action="${path}"><input name=title><textarea name=content></textarea><input type=hidden name=edit_mode value=true><input type=hidden name=assignee_ids value=""><button>Create Issue</button></form>`+submit);
      if(q.url===issue)return html(`<div id="issue-title-display"><h1>${rec.title} <span class="index">#7</span></h1></div><div id="issue-23"><div class="markup"><p>${rec.body}</p></div><div class="comment-header"><a class="author" href="/fjowner">fjowner</a></div></div><form class="form-fetch-action" method=post action="${comment}"><textarea name=content></textarea><button>Comment</button></form>`+submit);
    } else if(q.method==='POST' && ['/repo/create',path,comment,dest].includes(q.url)) {
      writes.push(q.url);let body=''; for await(const chunk of q)body+=chunk;
      if(q.url===path || q.url===comment)return r.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({redirect:q.url===path?issue:issue+'#issuecomment-9'}));
      const to=q.url==='/repo/create'?base:new URLSearchParams(body).get('redirect');
      if([base,issue,issue+'#issuecomment-9'].includes(to))return r.writeHead(303,{Location:to}).end();
    }
    r.writeHead(404).end();
  });
  try {
    await new Promise((ok,no)=>server.once('error',no).listen(443,'127.0.0.1',ok));await verifyFixture(host,443,cert);
    browser=await launch(process.argv[2],process.argv[3],[C.origin]);
    for(const [role,operation] of [['owner',ui.create],['collaborator',ui.comment]]) {
      stage=role;const gate=C.gate('install',role,rec);
      await fresh(browser,[C.origin],null,gate.policy,p=>operation(p,rec,gate,async a=>{spent.push(a);}));
      gate.settled(); assert.equal(rec.issue,'7');rec.issueId='23';
    }
    assert.deepEqual(spent,['repository','issue','comment']);assert.deepEqual(writes,['/repo/create',path,dest,comment,dest]);
    console.log('PASS: native issue and comment multipart forms with original JSON, bound delegate POST, 303 and destination (fixture only)');
  } finally {if(browser)await browser.close();await new Promise(ok=>server.close(ok));}
})().catch(e=>{const frames=(e.stack||'').split('\n').flatMap(row=>row.match(/(?:guest_forgejo_[a-z]+|forgejo-native-form-control)\.cjs:\d+(?=:)/g)||[]);console.error('Forgejo form fixture stopped:',stage, frames.join(' '));process.exitCode=1;});

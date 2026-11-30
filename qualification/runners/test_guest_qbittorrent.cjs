'use strict';
// No Chromium/transport. Exercise the *same* per-hop and gateway/local predicates.
const test = require('node:test'), assert = require('node:assert/strict');
const {appBoundary,gateway,anonymous,ownerHistory,matchingHistory} = require('./guest_qbittorrent.cjs');
const app = 'https://qbittorrent.p0.home.arpa', root = app+'/', session = 'https://keycloak-auth.p0.home.arpa/oauth2/auth';
const o = {infoHash:'a'.repeat(40), originalTorrentName:'p0v3-original-private.bin',length:131072,addedOn:49,
  downloadSha256:'b'.repeat(64),torrentSha256:'c'.repeat(64)};
const row = {hash:o.infoHash,name:o.originalTorrentName,size:o.length,added_on:o.addedOn,progress:1,downloaded:o.length,downloaded_session:0};
const actor = {subject:'00000000-0000-4000-8000-000000000001',login:'synthetic'};
const login = new URL('/api/v2/auth/login',app);
function response(url,status,frame,headers={}) {
  return {url:()=>url,status:()=>status,frame:()=>frame,fromServiceWorker:()=>false,
    request:()=>({isNavigationRequest:()=>true,method:()=>'GET',redirectedFrom:()=>null}),
    headerValues:async k=>headers[k]??[]};
}
function pageFor({status=202,subjects=[actor.subject],denied={status:403,body:'Forbidden'}}={}) {
  const frame = {}, text = {waitFor:async()=>{},innerText:async()=>''};
  return {mainFrame:()=>frame,locator:()=>text,evaluate:async()=>denied,
    goto:async url=>url===session?response(url,status,frame,{'x-auth-request-user':subjects,
      'x-auth-request-preferred-username':status===202?[actor.login]:[]}):response(root,200,frame)};
}

test('only original same-site reads and one exact local login; no peer operations',()=>{
  const gate = appBoundary(o,(u,m)=>u.href===session && m==='GET'), hop = (url,method='GET',body)=>gate.policy(new URL(url,app),method,'XHR',true,body);
  const local='username=synthetic&password=fixture';
  assert.ok(hop(session)); assert.throws(()=>gate.arm(actor.login,'fixture')); gate.localOnly();
  assert.equal(hop(session),false);
  assert.ok(hop('/api/v2/torrents/info?hashes='+o.infoHash));
  for (const path of ['/api/v2/torrents/info','/api/v2/torrents/add','/api/v2/torrents/addPeers','/api/v2/app/setPreferences']) {
    assert.equal(hop(path),false); assert.equal(hop(path,'POST'),false);
  }
  assert.equal(hop(login,'POST',local),false); gate.arm(actor.login,'fixture');
  assert.equal(hop('https://auth.p0.home.arpa/api/v2/auth/login','POST',local),false);
  assert.ok(hop(login,'POST',local)); assert.equal(hop(login,'POST',local),false); assert.throws(()=>gate.arm(actor.login,'fixture'));
  const bad=appBoundary(o); bad.localOnly(); bad.arm(actor.login,'fixture');
  assert.equal(bad.policy(login,'POST','XHR',true,local+'&password=other'),false);
  assert.equal(bad.policy(login,'POST','XHR',true,local),false);
});

test('gateway subject and local denial precede even requesting local custody',async()=>{
  await gateway(pageFor({status:401,subjects:[]}),null); await gateway(pageFor(),actor);
  for (const opts of [{subjects:['another']},{subjects:[actor.subject,actor.subject]},{status:401,subjects:[]},
    {denied:{status:200,body:'Forbidden'}},{denied:{status:403,body:'secret '+o.infoHash}}]) {
    let reads=0, writes=0;
    await assert.rejects(ownerHistory(pageFor(opts),o,actor,appBoundary(o),()=>{reads++;},()=>{writes++;}));
    assert.equal(reads,0); assert.equal(writes,0);
  }
});

test('anonymous requires the protected root redirect to the issuer, without original data',async()=>{
  const params = new URLSearchParams({client_id:'p0v3-edge',redirect_uri:'https://keycloak-auth.p0.home.arpa/oauth2/callback',
    response_type:'code',state:'bounded:'+root,code_challenge_method:'S256',code_challenge:'c'.repeat(43),scope:'email groups openid profile'});
  const issuer='https://auth.p0.home.arpa/realms/p0v3/protocol/openid-connect/auth?'+params;
  const page=pageFor({status:401,subjects:[]}), visit=page.goto;
  const r=response(issuer,200,page.mainFrame()), first={url:()=>root,method:()=>'GET',frame:page.mainFrame,
    isNavigationRequest:()=>true,redirectedFrom:()=>null,response:async()=>({status:()=>302,headerValue:async()=>issuer})};
  r.request=()=>({redirectedFrom:()=>first}); page.goto=async url=>url===root?r:visit(url);
  await anonymous(page,o);
  page.locator=()=>({waitFor:async()=>{},innerText:async()=>o.originalTorrentName});
  await assert.rejects(anonymous(page,o));
});

test('same context, local login and visible original row precede history corroboration',async()=>{
  const page=pageFor(), gate=appBoundary(o), seen=[], password='1'.repeat(64);
  page.waitForResponse=async()=>({status:()=>204,fromServiceWorker:()=>false});
  page.evaluate=async(fn,arg)=>{
    if (arg.path) {
      assert.equal(arg.path,'/api/v2/torrents/info?hashes='+o.infoHash);
      if (!gate.used()) {seen.push('denied');return {status:403,body:'Forbidden'};}
      seen.push('history');return {status:200,body:JSON.stringify([row])};
    }
    assert.ok(gate.policy(login,'POST','XHR',true,new URLSearchParams({username:arg.login,password:arg.password}).toString())); seen.push('submit');
  };
  const q = {click:async()=>seen.push('select'),and:()=>({first:()=>({waitFor:async()=>seen.push('visible'),innerText:async()=>'100%'})})};
  page.getByText=(name,opts)=>{assert.equal(name,o.originalTorrentName);assert.ok(opts.exact);return 'filename';};
  page.getByRole=role=>{assert.equal(role,'row');return {filter:({has})=>{assert.equal(has,'filename');return {getByText:()=>q};}};};
  await ownerHistory(page,o,actor,gate,async()=>{seen.push('local');return password;},async()=>seen.push('intent'));
  assert.deepEqual(seen,['denied','intent','local','submit','select','visible','history']);
  assert.equal(matchingHistory(o,{...row,added_on:50}),false);
});
